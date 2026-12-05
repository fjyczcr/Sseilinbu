//! IL2CPP 元数据表解码（静态）。
//!
//! 移植自原型工具的解码逻辑：keys 文件描述每张表的偏移、步长、列位置与解码链，
//! 这里只负责按图施工。所有偏移都以「文件基址 + header 槽位」计算。

use crate::binary::Binary;
use crate::chain::{self, Step};
use crate::json::Json;
use crate::keys::Keys;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

pub const M32: u32 = 0xFFFF_FFFF;
pub const M64: u64 = u64::MAX;

pub const TYPE_BOOLEAN: u8 = 0x02;
pub const TYPE_CHAR: u8 = 0x03;
pub const TYPE_I1: u8 = 0x04;
pub const TYPE_U1: u8 = 0x05;
pub const TYPE_I2: u8 = 0x06;
pub const TYPE_U2: u8 = 0x07;
pub const TYPE_I4: u8 = 0x08;
pub const TYPE_U4: u8 = 0x09;
pub const TYPE_I8: u8 = 0x0A;
pub const TYPE_U8: u8 = 0x0B;
pub const TYPE_R4: u8 = 0x0C;
pub const TYPE_R8: u8 = 0x0D;
pub const TYPE_STRING: u8 = 0x0E;
pub const TYPE_PTR: u8 = 0x0F;
pub const TYPE_BYREF: u8 = 0x10;
pub const TYPE_VALUETYPE: u8 = 0x11;
pub const TYPE_CLASS: u8 = 0x12;
pub const TYPE_VAR: u8 = 0x13;
pub const TYPE_ARRAY: u8 = 0x14;
pub const TYPE_GENERICINST: u8 = 0x15;
pub const TYPE_I: u8 = 0x18;
pub const TYPE_U: u8 = 0x19;
pub const TYPE_OBJECT: u8 = 0x1C;
pub const TYPE_SZARRAY: u8 = 0x1D;
pub const TYPE_MVAR: u8 = 0x1E;

pub const FIELD_STATIC: u32 = 0x10;
pub const FIELD_LITERAL: u32 = 0x40;
pub const STATIC_TOKEN_FLAG: u32 = 0x0400_0000;

pub fn primitive_name(kind: u8) -> Option<&'static str> {
    Some(match kind {
        0x01 => "void",
        TYPE_BOOLEAN => "bool",
        TYPE_CHAR => "char",
        TYPE_I1 => "sbyte",
        TYPE_U1 => "byte",
        TYPE_I2 => "short",
        TYPE_U2 => "ushort",
        TYPE_I4 => "int",
        TYPE_U4 => "uint",
        TYPE_I8 => "long",
        TYPE_U8 => "ulong",
        TYPE_R4 => "float",
        TYPE_R8 => "double",
        TYPE_STRING => "string",
        TYPE_I => "IntPtr",
        TYPE_U => "UIntPtr",
        TYPE_OBJECT => "object",
        0x16 => "TypedReference",
        _ => return None,
    })
}

#[derive(Debug, Clone, Copy)]
pub struct Il2CppType {
    pub index: u32,
    pub kind: u8,
    pub data: u64,
    pub attrs: u16,
}

#[derive(Debug, Clone)]
pub struct Field {
    pub index: u32,
    pub name: String,
    pub type_index: u32,
    pub offset: Option<u32>,
    pub attrs: u32,
    pub token: u32,
}

impl Field {
    pub fn is_static(&self) -> bool {
        self.attrs & FIELD_STATIC != 0
    }

    pub fn is_literal(&self) -> bool {
        self.attrs & FIELD_LITERAL != 0
    }
}

#[derive(Debug, Clone)]
pub struct Method {
    pub index: u32,
    pub name: String,
    pub rva: u32,
    pub return_type: i64,
    pub flags: u32,
}

#[derive(Debug, Clone)]
pub struct Property {
    pub index: u32,
    pub name: String,
    pub get: Option<u16>,
    pub set: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct TypeDef {
    pub index: u32,
    pub name: String,
    pub namespace: String,
    pub image: i64,
    pub declaring: Option<u32>,
    pub parent: Option<u32>,
    pub field_start: u32,
    pub field_count: u32,
    pub method_start: u32,
    pub method_count: u32,
    pub property_start: u32,
    pub property_count: u32,
    pub nested: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct Image {
    pub index: u32,
    pub name: String,
    pub type_start: u32,
    pub type_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Global,
    Startup,
}

#[derive(Debug)]
struct Column {
    at: u32,
    width: u32,
    steps: Vec<Step>,
    nullable: bool,
    own_key: Option<Vec<Step>>,
}

#[derive(Debug)]
struct Table {
    file: FileKind,
    base: i64,
    size: u32,
    key: Option<Vec<Step>>,
    cols: HashMap<String, Column>,
}

pub struct Metadata {
    pub exe: Binary,
    pub keys: Keys,
    g: Vec<u8>,
    s: Vec<u8>,
    hdr: i64,
    mhy: u32,
    creg: u32,
    mreg: u32,
    tables: RefCell<HashMap<String, Rc<Table>>>,
    strings: RefCell<HashMap<u32, String>>,
    images: RefCell<Option<Rc<Vec<Image>>>>,
    types: RefCell<Option<Rc<Vec<TypeDef>>>>,
}

impl Metadata {
    pub fn open(
        exe_path: &std::path::Path,
        global: &std::path::Path,
        startup: &std::path::Path,
        keys: Keys,
    ) -> Result<Metadata, String> {
        let exe = Binary::load(exe_path)?;
        let g = std::fs::read(global).map_err(|e| format!("读取 {} 失败: {e}", global.display()))?;
        let s = std::fs::read(startup).map_err(|e| format!("读取 {} 失败: {e}", startup.display()))?;
        Metadata::from_parts(exe, g, s, keys)
    }

    /// 用已经载入的 exe 与两份 metadata 构造（推导流程里 exe 有 400 MB+，只载入一次）。
    pub fn from_parts(exe: Binary, g: Vec<u8>, s: Vec<u8>, keys: Keys) -> Result<Metadata, String> {
        let hdr = keys.int("global_header")? as i64;
        let mhy = u32::try_from(keys.int("exe.mhy")?).map_err(|_| "exe.mhy 超出 32 位")?;
        let creg = u32::try_from(keys.int("exe.code_registration")?).map_err(|_| "exe.code_registration 超出 32 位")?;
        let mreg = u32::try_from(keys.int("exe.metadata_registration")?)
            .map_err(|_| "exe.metadata_registration 超出 32 位")?;
        Ok(Metadata {
            exe,
            keys,
            g,
            s,
            hdr,
            mhy,
            creg,
            mreg,
            tables: RefCell::new(HashMap::new()),
            strings: RefCell::new(HashMap::new()),
            images: RefCell::new(None),
            types: RefCell::new(None),
        })
    }

    /// 换一套 keys 并清缓存（推导过程里 draft 会不断长大，每轮都要重新解释）。
    pub fn reload(&mut self, keys: Keys) -> Result<(), String> {
        self.hdr = keys.int("global_header")? as i64;
        self.mhy = u32::try_from(keys.int("exe.mhy")?).map_err(|_| "exe.mhy 超出 32 位")?;
        self.creg =
            u32::try_from(keys.int("exe.code_registration")?).map_err(|_| "exe.code_registration 超出 32 位")?;
        self.mreg = u32::try_from(keys.int("exe.metadata_registration")?)
            .map_err(|_| "exe.metadata_registration 超出 32 位")?;
        self.keys = keys;
        self.tables.borrow_mut().clear();
        self.strings.borrow_mut().clear();
        *self.images.borrow_mut() = None;
        *self.types.borrow_mut() = None;
        Ok(())
    }

    pub fn global(&self) -> &[u8] {
        &self.g
    }

    pub fn startup(&self) -> &[u8] {
        &self.s
    }

    pub fn header(&self, name: &str) -> Result<i64, String> {
        let spec = self.keys.get(&format!("header.{name}"))?;
        let slot = chain::parse_int(spec.get("slot").ok_or("header 槽位缺失")?)?;
        let raw = self.exe.u32(self.mhy + slot as u32)?;
        let steps = chain::compile(spec.get("steps").and_then(|v| v.as_arr()).unwrap_or(&[]))?;
        let v = chain::apply(&steps, raw as u64, None, 32);
        Ok(chain::signed(v, 32))
    }

    fn file_data(&self, kind: FileKind) -> (&[u8], i64) {
        match kind {
            FileKind::Global => (&self.g, self.hdr),
            FileKind::Startup => (&self.s, 0),
        }
    }

    fn table(&self, name: &str) -> Result<Rc<Table>, String> {
        if let Some(t) = self.tables.borrow().get(name) {
            return Ok(t.clone());
        }
        let spec = self.keys.get(&format!("tables.{name}"))?;
        let file = if spec.get("file").and_then(|v| v.as_str()) == Some("startup") {
            FileKind::Startup
        } else {
            FileKind::Global
        };
        let (_, file_base) = self.file_data(file);
        let offset_name = spec
            .get("offset")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("表 {name} 缺少 offset"))?;
        let start = if let Some(v) = spec.get("offset_value") {
            chain::parse_int(v)? as i64
        } else {
            self.header(offset_name)?
        };
        let size = chain::parse_int(spec.get("size").ok_or("表缺少 size")?)? as u32;
        let key = match spec.get("key") {
            Some(Json::Arr(steps)) => Some(chain::compile(steps)?),
            Some(_) => return Err(format!("表 {name} 的 key 不是数组")),
            None => None,
        };
        let mut cols = HashMap::new();
        if let Some(map) = spec.get("columns").and_then(|v| v.as_obj()) {
            for (col_name, col) in map {
                let at = chain::parse_int(col.get("at").ok_or("列缺少 at")?)? as u32;
                let width = match col.get("width") {
                    Some(v) => v.as_i64().ok_or("列宽不是整数")? as u32,
                    None => 32,
                };
                let steps = match col.get("steps") {
                    Some(Json::Arr(v)) => chain::compile(v)?,
                    Some(_) => return Err(format!("列 {name}.{col_name} 的 steps 不是数组")),
                    None => Vec::new(),
                };
                let own_key = match col.get("key") {
                    Some(Json::Arr(v)) => Some(chain::compile(v)?),
                    Some(_) => return Err(format!("列 {name}.{col_name} 的 key 不是数组")),
                    None => None,
                };
                cols.insert(
                    col_name.clone(),
                    Column {
                        at,
                        width,
                        steps,
                        nullable: col.get("nullable").and_then(|v| v.as_bool_simple()).unwrap_or(false),
                        own_key,
                    },
                );
            }
        }
        let table = Table {
            file,
            base: file_base + start,
            size,
            key,
            cols,
        };
        let rc = Rc::new(table);
        self.tables.borrow_mut().insert(name.to_string(), rc.clone());
        Ok(rc)
    }

    fn table_data(&self, t: &Table) -> &[u8] {
        self.file_data(t.file).0
    }

    /// 表几何：(数据, 基址, 记录大小)。
    ///
    /// 原型里的 `_table()` 把这个三元组直接交给 derive 逻辑去按字节读取；
    /// 这里只暴露只读视图，越界截断语义由调用方决定（与 Python 的切片一致）。
    pub fn table_geometry(&self, name: &str) -> Result<(&[u8], i64, u32), String> {
        let t = self.table(name)?;
        let data = self.table_data(&t);
        Ok((data, t.base, t.size))
    }

    pub fn table_count(&self, name: &str) -> Result<u32, String> {
        let spec = self.keys.get(&format!("tables.{name}"))?;
        if let Some(v) = spec.get("count_value") {
            return Ok(chain::parse_int(v)? as u32);
        }
        let count_slot = match spec.get("count").and_then(|v| v.as_str()) {
            Some(slot) => slot,
            None => return Ok(0),
        };
        let size = chain::parse_int(spec.get("size").ok_or("表缺少 size")?)?;
        let raw = self.header(count_slot)?;
        if raw < 0 {
            return Ok(0);
        }
        Ok((raw as u64 / size) as u32)
    }

    pub fn record_key(&self, table: &str, index: u32) -> Result<Option<u64>, String> {
        let t = self.table(table)?;
        Ok(t.key
            .as_ref()
            .map(|steps| chain::apply(steps, index as u64, None, 64) & M32 as u64))
    }

    fn column_raw(&self, table: &str, col: &str, index: u32, key: Option<u64>) -> Result<Option<u64>, String> {
        let t = self.table(table)?;
        let Some(c) = t.cols.get(col) else {
            return Ok(None);
        };
        let pos = t.base + t.size as i64 * index as i64 + c.at as i64;
        if pos < 0 {
            return Err(format!("表 {table}.{col} 位置为负: {pos}"));
        }
        let width_bytes = (c.width as usize).div_ceil(8);
        let data = self.table_data(&t);
        let pos = pos as usize;
        if pos + width_bytes > data.len() {
            return Err(format!(
                "表 {table}.{col} 越界: pos {pos:#x} + {width_bytes} > {}",
                data.len()
            ));
        }
        let mut raw = 0u64;
        for i in 0..width_bytes {
            raw |= (data[pos + i] as u64) << (8 * i);
        }
        let effective_key = match (&c.own_key, key) {
            (Some(steps), _) => Some(chain::apply(steps, index as u64, None, 64) & M32 as u64),
            (None, Some(k)) => {
                if t.key.is_some() {
                    Some(k)
                } else {
                    None
                }
            }
            (None, None) => t
                .key
                .as_ref()
                .map(|steps| chain::apply(steps, index as u64, None, 64) & M32 as u64),
        };
        let v = chain::apply(&c.steps, raw, effective_key, c.width);
        if c.nullable && v == chain::mask(c.width) {
            return Ok(None);
        }
        Ok(Some(v))
    }

    pub fn column(&self, table: &str, col: &str, index: u32, key: Option<u64>) -> Result<Option<u64>, String> {
        self.column_raw(table, col, index, key)
    }

    pub fn string(&self, index: u32) -> Result<String, String> {
        if index == M32 {
            return Ok(String::new());
        }
        if let Some(hit) = self.strings.borrow().get(&index) {
            return Ok(hit.clone());
        }
        let spec = self.keys.get("strings")?;
        let masks = match spec.get("index_masks").and_then(|v| v.as_arr()) {
            Some(arr) => arr.iter().map(chain::parse_int).collect::<Result<Vec<_>, _>>()?,
            None => vec![0xFFFFFF, 0xFFFFFF],
        };
        let mask = if index >> 31 != 0 { masks[1] } else { masks[0] } as u32;
        let shift = 32 - mask.leading_zeros();
        let off = index & mask;
        let len_mask: u32 = if masks[0] == masks[1] {
            0xFF
        } else {
            (1u32 << (31 - shift)) - 1
        };
        let length = (index >> shift) & len_mask;
        let base = self.hdr
            + self.header(
                spec.get("offset")
                    .and_then(|v| v.as_str())
                    .ok_or("strings.offset 缺失")?,
            )?
            + off as i64;
        let key_steps = chain::compile(spec.get("key").and_then(|v| v.as_arr()).ok_or("strings.key 缺失")?)?;
        let step = chain::parse_int(spec.get("step").ok_or("strings.step 缺失")?)?;
        let mut key = chain::apply(&key_steps, off as u64, None, 64);
        let mut out = Vec::with_capacity(length as usize);
        let base = base.max(0) as usize;
        for i in 0..(length as usize).div_ceil(8) {
            let mut chunk = [0u8; 8];
            let start = base + 8 * i;
            if start < self.g.len() {
                let end = (start + 8).min(self.g.len());
                chunk[..end - start].copy_from_slice(&self.g[start..end]);
            }
            let v = u64::from_le_bytes(chunk) ^ key;
            out.extend_from_slice(&v.to_le_bytes());
            key = key.wrapping_add(step);
        }
        out.truncate(length as usize);
        let text = String::from_utf8_lossy(&out).to_string();
        self.strings.borrow_mut().insert(index, text.clone());
        Ok(text)
    }

    fn literal_pos(&self, i: u32) -> Result<u32, String> {
        let spec = self.keys.get("tables.literals")?;
        let t = self.table("literals")?;
        let data = self.table_data(&t);
        let pos = t.base + 4 * i as i64;
        if pos < 0 || pos as usize + 4 > data.len() {
            return Err(format!("literals 位置越界: {i}"));
        }
        let raw = u32::from_le_bytes(data[pos as usize..pos as usize + 4].try_into().unwrap()) as u64;
        let key_steps = chain::compile(spec.get("key").and_then(|v| v.as_arr()).ok_or("literals.key 缺失")?)?;
        let k = chain::apply(&key_steps, i as u64, None, 64) & M32 as u64;
        let col = spec
            .get("columns")
            .and_then(|c| c.get("position"))
            .ok_or("literals.columns.position 缺失")?;
        let steps = chain::compile(col.get("steps").and_then(|v| v.as_arr()).unwrap_or(&[]))?;
        Ok(chain::apply(&steps, raw, Some(k), 32) as u32)
    }

    pub fn literal(&self, i: u32) -> Result<Vec<u8>, String> {
        let spec = self.keys.get("literals")?;
        let a = self.literal_pos(i)? as u64;
        let b = self.literal_pos(i + 1)? as u64;
        let n = (b.wrapping_sub(a) & M32 as u64) as u32;
        let start =
            self.hdr + self.header(spec.get("data").and_then(|v| v.as_str()).ok_or("literals.data 缺失")?)? + a as i64;
        let key_steps = chain::compile(spec.get("key").and_then(|v| v.as_arr()).ok_or("literals.key 缺失")?)?;
        let step = chain::parse_int(spec.get("step").ok_or("literals.step 缺失")?)?;
        let mut key = chain::apply(&key_steps, i as u64, None, 64);
        let mut out = Vec::with_capacity(n as usize);
        let start = start.max(0) as usize;
        for q in 0..(n as usize).div_ceil(8) {
            let mut chunk = [0u8; 8];
            let s = start + 8 * q;
            if s < self.g.len() {
                let e = (s + 8).min(self.g.len());
                chunk[..e - s].copy_from_slice(&self.g[s..e]);
            }
            let v = u64::from_le_bytes(chunk) ^ key;
            out.extend_from_slice(&v.to_le_bytes());
            key = key.wrapping_add(step);
        }
        out.truncate(n as usize);
        Ok(out)
    }

    pub fn images(&self) -> Result<Rc<Vec<Image>>, String> {
        if let Some(v) = self.images.borrow().as_ref() {
            return Ok(v.clone());
        }
        let n = self.table_count("images")?;
        let mut out = Vec::with_capacity(n as usize);
        for i in 0..n {
            let k = self.record_key("images", i)?;
            let name = self.string(self.column("images", "name", i, k)?.unwrap_or(M32 as u64) as u32)?;
            let type_start = self.column("images", "type_start", i, k)?.unwrap_or(0) as u32;
            let type_count = self.column("images", "type_count", i, k)?.unwrap_or(0) as u32;
            out.push(Image {
                index: i,
                name,
                type_start,
                type_count,
            });
        }
        let rc = Rc::new(out);
        *self.images.borrow_mut() = Some(rc.clone());
        Ok(rc)
    }

    pub fn type_count(&self) -> Result<u32, String> {
        self.table_count("types")
    }

    pub fn type_size(&self) -> u64 {
        self.keys
            .opt("registration.type_size")
            .and_then(|v| match v {
                Json::Int(i) => Some(*i as u64),
                Json::Str(s) => chain::parse_int_str(s).ok(),
                _ => None,
            })
            .unwrap_or(16)
    }

    pub fn types_base(&self) -> Result<u32, String> {
        let off = self.keys.int("registration.types")? as u32;
        self.exe.ptr(self.mreg + off)
    }

    pub fn il2cpp_type(&self, index: u32) -> Result<Il2CppType, String> {
        let base = self.types_base()?;
        let size = self.type_size() as u32;
        let addr = base
            .checked_add(size.checked_mul(index).ok_or("类型索引溢出")?)
            .ok_or("类型地址溢出")?;
        let n = self.type_size() as usize;
        let b = self.exe.read(addr, n)?;
        if n == 16 {
            let data = u64::from_le_bytes(b[0..8].try_into().unwrap());
            let attrs = u16::from_le_bytes(b[8..10].try_into().unwrap());
            let kind = b[10];
            Ok(Il2CppType {
                index,
                kind,
                data,
                attrs,
            })
        } else {
            let data = u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64;
            let attrs = u16::from_le_bytes(b[4..6].try_into().unwrap());
            let kind = b[6];
            Ok(Il2CppType {
                index,
                kind,
                data,
                attrs,
            })
        }
    }

    pub fn type_at_va(&self, va: u64) -> Result<Il2CppType, String> {
        let base = self.types_base()? as u64;
        let size = self.type_size();
        let off = va
            .checked_sub(self.exe.base)
            .and_then(|v| v.checked_sub(base))
            .ok_or_else(|| format!("类型 VA {va:#x} 不在类型表内"))?;
        self.il2cpp_type((off / size) as u32)
    }

    pub fn element_type(&self, ty: Il2CppType) -> Result<Il2CppType, String> {
        if self.type_size() == 16 {
            self.type_at_va(ty.data)
        } else {
            self.il2cpp_type(ty.data as u32)
        }
    }

    pub fn generic_class(&self, index: u32) -> Result<(u32, Vec<Il2CppType>), String> {
        let inst = self.column("generic_classes", "inst", index, None)?.unwrap_or(0) as u32;
        let tdi = self.column("generic_classes", "type", index, None)?.unwrap_or(0) as u32;
        let off = self.keys.int("registration.generic_insts")? as u32;
        let insts = self.exe.ptr(self.mreg + off)?;
        let b = self.exe.read(insts + 16 * inst, 16)?;
        let argc = u64::from_le_bytes(b[0..8].try_into().unwrap());
        let argv = u64::from_le_bytes(b[8..16].try_into().unwrap());
        let mut args = Vec::with_capacity(argc as usize);
        for k in 0..argc {
            let p = argv
                .checked_sub(self.exe.base)
                .and_then(|v| v.checked_add(8 * k))
                .ok_or("泛型参数指针溢出")? as u32;
            let va = self.exe.u64(p)?;
            args.push(self.type_at_va(va)?);
        }
        Ok((tdi, args))
    }

    pub fn field_tokens(&self, t: &TypeDef) -> Result<Vec<u32>, String> {
        let idx = self.table("type_token_index")?;
        let rng = self.table("token_ranges")?;
        let tok = self.table("field_tokens")?;
        let spec = self.keys.get("tables.token_ranges")?;
        let row_pos = idx.base + 4 * t.index as i64;
        let idx_data = self.table_data(&idx);
        if row_pos < 0 || row_pos as usize + 4 > idx_data.len() {
            return Err("type_token_index 越界".into());
        }
        let row = i32::from_le_bytes(idx_data[row_pos as usize..row_pos as usize + 4].try_into().unwrap());
        let start_off = chain::parse_int(
            spec.get("columns")
                .and_then(|c| c.get("field_token_start"))
                .and_then(|c| c.get("at"))
                .ok_or("token_ranges 列缺失")?,
        )?;
        let rng_data = self.table_data(&rng);
        let size = chain::parse_int(spec.get("size").ok_or("token_ranges.size 缺失")?)? as i64;
        let at = rng.base + size * row as i64 + start_off as i64;
        if at < 0 || at as usize + 4 > rng_data.len() {
            return Err("token_ranges 越界".into());
        }
        let start = u32::from_le_bytes(rng_data[at as usize..at as usize + 4].try_into().unwrap());
        let tok_data = self.table_data(&tok);
        let mut out = Vec::with_capacity(t.field_count as usize);
        for j in 0..t.field_count {
            let p = tok.base + 4 * (start as i64 + j as i64);
            if p < 0 || p as usize + 4 > tok_data.len() {
                return Err("field_tokens 越界".into());
            }
            out.push(u32::from_le_bytes(
                tok_data[p as usize..p as usize + 4].try_into().unwrap(),
            ));
        }
        Ok(out)
    }

    pub fn fields(&self, t: &TypeDef) -> Result<Vec<Field>, String> {
        let tokens = if t.field_count > 0 {
            self.field_tokens(t).unwrap_or_else(|_| vec![0; t.field_count as usize])
        } else {
            Vec::new()
        };
        let mut out = Vec::with_capacity(t.field_count as usize);
        for j in 0..t.field_count {
            let fi = t.field_start + j;
            let k = self.record_key("fields", fi)?;
            let ti = self.column("fields", "type", fi, k)?.unwrap_or(M32 as u64) as u32;
            let ty = self.il2cpp_type(ti)?;
            let token = tokens.get(j as usize).copied().unwrap_or(0);
            let off = if token & STATIC_TOKEN_FLAG != 0 || ty.attrs as u32 & FIELD_STATIC != 0 {
                None
            } else {
                Some(token & 0xFFFFFF)
            };
            let name = self.string(self.column("fields", "name", fi, k)?.unwrap_or(M32 as u64) as u32)?;
            out.push(Field {
                index: fi,
                name,
                type_index: ti,
                offset: off,
                attrs: ty.attrs as u32,
                token,
            });
        }
        Ok(out)
    }

    pub fn methods(&self, t: &TypeDef) -> Result<Vec<Method>, String> {
        let off = self.keys.int("registration.method_pointers")? as u32;
        let ptrs = self.exe.ptr(self.creg + off)?;
        let mut out = Vec::with_capacity(t.method_count as usize);
        for j in 0..t.method_count {
            let mi = t.method_start + j;
            let p = self.exe.u64(ptrs + 8 * mi)?;
            let rva = if p == 0 {
                0
            } else {
                u32::try_from(p - self.exe.base).map_err(|_| "方法指针超出 32 位")?
            };
            let k = self.record_key("methods", mi)?;
            let name = self.string(self.column("methods", "name", mi, k)?.unwrap_or(M32 as u64) as u32)?;
            let return_type = self
                .column("methods", "return_type", mi, k)?
                .map(|v| v as i64)
                .unwrap_or(-1);
            let flags = self.column("methods", "flags", mi, k)?.unwrap_or(0) as u32;
            out.push(Method {
                index: mi,
                name,
                rva,
                return_type,
                flags,
            });
        }
        Ok(out)
    }

    pub fn properties(&self, t: &TypeDef) -> Result<Vec<Property>, String> {
        let mut out = Vec::with_capacity(t.property_count as usize);
        for j in 0..t.property_count {
            let pi = t.property_start + j;
            let k = self.record_key("properties", pi)?;
            let name = self.string(self.column("properties", "name", pi, k)?.unwrap_or(M32 as u64) as u32)?;
            let get = self.column("properties", "get", pi, k)?.map(|v| v as u16);
            let set = self.column("properties", "set", pi, k)?.map(|v| v as u16);
            out.push(Property {
                index: pi,
                name,
                get,
                set,
            });
        }
        Ok(out)
    }

    pub fn types(&self) -> Result<Rc<Vec<TypeDef>>, String> {
        if let Some(v) = self.types.borrow().as_ref() {
            return Ok(v.clone());
        }
        let images = self.images()?;
        let mut owner: HashMap<u32, i64> = HashMap::new();
        for img in images.iter() {
            for t in img.type_start..img.type_start.saturating_add(img.type_count) {
                owner.insert(t, img.index as i64);
            }
        }
        let count = self.type_count()?;
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count {
            let g = |c: &str| self.column("types", c, i, None);
            let name = self.string(g("name")?.unwrap_or(M32 as u64) as u32)?;
            let namespace = self.string(g("namespace")?.unwrap_or(M32 as u64) as u32)?;
            out.push(TypeDef {
                index: i,
                name,
                namespace,
                image: owner.get(&i).copied().unwrap_or(-1),
                declaring: g("declaring")?.map(|v| v as u32),
                parent: g("parent")?.map(|v| v as u32),
                field_start: g("field_start")?.unwrap_or(0) as u32,
                field_count: g("field_count")?.unwrap_or(0) as u32,
                method_start: g("method_start")?.unwrap_or(0) as u32,
                method_count: g("method_count")?.unwrap_or(0) as u32,
                property_start: g("property_start")?.unwrap_or(0) as u32,
                property_count: g("property_count")?.unwrap_or(0) as u32,
                nested: Vec::new(),
            });
        }
        // 嵌套关系：declaring 指向外层类型
        for idx in 0..out.len() {
            if let Some(decl) = out[idx].declaring {
                if let Ok(ty) = self.il2cpp_type(decl) {
                    if matches!(ty.kind, TYPE_CLASS | TYPE_VALUETYPE) && (ty.data as usize) < out.len() {
                        let outer = ty.data as usize;
                        let child = out[idx].index;
                        out[outer].nested.push(child);
                    }
                }
            }
        }
        let rc = Rc::new(out);
        *self.types.borrow_mut() = Some(rc.clone());
        Ok(rc)
    }

    pub fn default_values(&self) -> Result<HashMap<u32, (u32, u32)>, String> {
        let mut out = HashMap::new();
        for j in 0..self.table_count("field_defaults")? {
            let field = self.column("field_defaults", "field", j, None)?.unwrap_or(M32 as u64) as u32;
            let data = self.column("field_defaults", "data", j, None)?.unwrap_or(M32 as u64) as u32;
            let ty = self.column("field_defaults", "type", j, None)?.unwrap_or(M32 as u64) as u32;
            out.insert(field, (data, ty));
        }
        Ok(out)
    }

    pub fn constant(&self, field_index: u32, defaults: &HashMap<u32, (u32, u32)>) -> Result<Option<Json>, String> {
        let Some(&(data_index, type_index)) = defaults.get(&field_index) else {
            return Ok(None);
        };
        if data_index == M32 {
            return Ok(None);
        }
        let ty = self.il2cpp_type(type_index)?;
        let data_name = self
            .keys
            .get("default_data")
            .ok()
            .and_then(|v| v.as_str())
            .ok_or("default_data 缺失")?;
        let p = self.hdr + self.header(data_name)? + data_index as i64;
        if p < 0 {
            return Ok(None);
        }
        let p = p as usize;
        let g = &self.g;
        if ty.kind == TYPE_STRING {
            if p + 4 > g.len() {
                return Ok(None);
            }
            let n = i32::from_le_bytes(g[p..p + 4].try_into().unwrap());
            if n < 0 {
                return Ok(None);
            }
            let end = (p + 4 + n as usize).min(g.len());
            return Ok(Some(Json::Str(String::from_utf8_lossy(&g[p + 4..end]).to_string())));
        }
        let read_fmt = |fmt: &str, n: usize| -> Result<Option<Json>, String> {
            if p + n > g.len() {
                return Ok(None);
            }
            let b = &g[p..p + n];
            Ok(Some(match fmt {
                "bool" => Json::Bool(b[0] != 0),
                "i8" => Json::Int(b[0] as i8 as i64),
                "u8" => Json::Int(b[0] as i64),
                "i16" => Json::Int(i16::from_le_bytes(b.try_into().unwrap()) as i64),
                "u16" => Json::Int(u16::from_le_bytes(b.try_into().unwrap()) as i64),
                "i32" => Json::Int(i32::from_le_bytes(b.try_into().unwrap()) as i64),
                "u32" => Json::Int(u32::from_le_bytes(b.try_into().unwrap()) as i64),
                "i64" => Json::Int(i64::from_le_bytes(b.try_into().unwrap())),
                "u64" => Json::Int(u64::from_le_bytes(b.try_into().unwrap()) as i64),
                "f32" => Json::Float(f32::from_le_bytes(b.try_into().unwrap()) as f64),
                "f64" => Json::Float(f64::from_le_bytes(b.try_into().unwrap())),
                _ => return Ok(None),
            }))
        };
        let hit = match ty.kind {
            TYPE_BOOLEAN => read_fmt("bool", 1)?,
            TYPE_CHAR => read_fmt("u16", 2)?,
            TYPE_I1 => read_fmt("i8", 1)?,
            TYPE_U1 => read_fmt("u8", 1)?,
            TYPE_I2 => read_fmt("i16", 2)?,
            TYPE_U2 => read_fmt("u16", 2)?,
            TYPE_I4 => read_fmt("i32", 4)?,
            TYPE_U4 => read_fmt("u32", 4)?,
            TYPE_I8 => read_fmt("i64", 8)?,
            TYPE_U8 => read_fmt("u64", 8)?,
            TYPE_R4 => read_fmt("f32", 4)?,
            TYPE_R8 => read_fmt("f64", 8)?,
            _ => None,
        };
        if hit.is_some() {
            return Ok(hit);
        }
        if ty.kind == TYPE_VALUETYPE {
            let types = self.types()?;
            let enum_idx = ty.data as usize;
            if enum_idx < types.len() {
                let fields = self.fields(&types[enum_idx])?;
                if let Some(under) = fields.iter().find(|f| f.name == "value__") {
                    let ukind = self.il2cpp_type(under.type_index)?.kind;
                    let fmt = match ukind {
                        TYPE_I1 => ("i8", 1),
                        TYPE_U1 => ("u8", 1),
                        TYPE_I2 => ("i16", 2),
                        TYPE_U2 => ("u16", 2),
                        TYPE_I4 => ("i32", 4),
                        TYPE_U4 => ("u32", 4),
                        TYPE_I8 => ("i64", 8),
                        TYPE_U8 => ("u64", 8),
                        _ => ("i32", 4),
                    };
                    return read_fmt(fmt.0, fmt.1);
                }
            }
        }
        Ok(None)
    }

    pub fn usage_count(&self) -> Result<u32, String> {
        let capacity = {
            let u = self.table("usages")?;
            let udata = self.table_data(&u);
            ((udata.len() as i64 - u.base).max(0) / u.size as i64) as u64
        };
        let mut prev = self.column("usage_lists", "boundary", 0, None)?.unwrap_or(0);
        let ul = self.table("usage_lists")?;
        let data_len = self.table_data(&ul).len() as i64;
        let mut i = 1u32;
        while 4 * (i as i64 + 1) <= data_len {
            let cur = self.column("usage_lists", "boundary", i, None)?.unwrap_or(0);
            if cur < prev || cur > capacity {
                break;
            }
            prev = cur;
            i += 1;
        }
        Ok(prev as u32)
    }

    pub fn usages(&self) -> Result<HashMap<u32, HashMap<u32, u32>>, String> {
        let mut out: HashMap<u32, HashMap<u32, u32>> = HashMap::new();
        for i in 0..self.usage_count()? {
            let k = self.record_key("usages", i)?;
            let src = self.column("usages", "source", i, k)?.unwrap_or(0) as u32;
            let dst = self.column("usages", "destination", i, k)?.unwrap_or(0) as u32;
            out.entry(src >> 29).or_default().insert(dst, src & 0x1FFF_FFFF);
        }
        Ok(out)
    }

    pub fn usage_arrays(&self) -> Result<HashMap<String, (u64, u32)>, String> {
        let struct_rva =
            u32::try_from(self.keys.int("exe.metadata_usages")?).map_err(|_| "metadata_usages 超出 32 位")?;
        let mut out = HashMap::new();
        if let Some(map) = self.keys.get("usage_arrays")?.as_obj() {
            for (name, spec) in map {
                let kind = spec
                    .get("kind")
                    .and_then(|v| v.as_i64())
                    .ok_or("usage_arrays.kind 缺失")? as u64;
                let at = chain::parse_int(spec.get("at").ok_or("usage_arrays.at 缺失")?)? as u32;
                let base = self.exe.ptr(struct_rva + at)?;
                out.insert(name.clone(), (kind, base));
            }
        }
        Ok(out)
    }

    /// type_info 使用点：RVA（8 字节槽）→ Il2CppClass/TypeInfo 索引。
    ///
    /// 序列化器里的 `lea reg, [rip+disp]` 取到的类型指针就是这些槽，
    /// 用它可以把 oneof case 的运行时类型解析回元数据索引。
    pub fn type_info_rvas(&self) -> Result<HashMap<u64, u32>, String> {
        let arrays = self.usage_arrays()?;
        let usages = self.usages()?;
        let mut out: HashMap<u64, u32> = HashMap::new();
        let Some(type_info) = usages.get(&1) else {
            return Ok(out);
        };
        for (kind, base) in arrays.values() {
            if *kind != 1 {
                continue;
            }
            for (slot, src) in type_info.iter() {
                out.insert(*base as u64 + (*slot as u64) * 8, *src);
            }
        }
        Ok(out)
    }

    pub fn type_name(&self, index: u32, full: bool) -> Result<String, String> {
        let ty = self.il2cpp_type(index)?;
        self.name_of(ty, full)
    }

    pub fn name_of(&self, ty: Il2CppType, full: bool) -> Result<String, String> {
        if let Some(name) = primitive_name(ty.kind) {
            return Ok(name.to_string());
        }
        if matches!(ty.kind, TYPE_CLASS | TYPE_VALUETYPE) {
            return self.typedef_name(ty.data as u32, full);
        }
        if ty.kind == TYPE_GENERICINST {
            let (tdi, args) = self.generic_class(ty.data as u32)?;
            let base = self.typedef_name(tdi, full)?;
            let base = base.split('`').next().unwrap_or(&base).to_string();
            let mut parts = Vec::with_capacity(args.len());
            for a in args {
                parts.push(self.name_of(a, full)?);
            }
            return Ok(format!("{base}<{}>", parts.join(", ")));
        }
        if ty.kind == TYPE_SZARRAY {
            return Ok(format!("{}[]", self.name_of(self.element_type(ty)?, full)?));
        }
        if ty.kind == TYPE_PTR {
            return Ok(format!("{}*", self.name_of(self.element_type(ty)?, full)?));
        }
        if matches!(ty.kind, TYPE_VAR | TYPE_MVAR) {
            return Ok(format!("T{}", ty.data & 0xFFFF));
        }
        Ok(format!("<type {:#x}>", ty.kind))
    }

    pub fn typedef_name(&self, i: u32, full: bool) -> Result<String, String> {
        let types = self.types()?;
        let t = types.get(i as usize).ok_or_else(|| format!("类型索引 {i} 越界"))?;
        if !full {
            return Ok(t.name.clone());
        }
        if let Some(decl) = t.declaring {
            let outer = self.il2cpp_type(decl)?;
            if matches!(outer.kind, TYPE_CLASS | TYPE_VALUETYPE) {
                return Ok(format!("{}.{}", self.typedef_name(outer.data as u32, true)?, t.name));
            }
        }
        Ok(if t.namespace.is_empty() {
            t.name.clone()
        } else {
            format!("{}.{}", t.namespace, t.name)
        })
    }

    pub fn parent_typedef(&self, t: &TypeDef) -> Result<Option<u32>, String> {
        let Some(parent) = t.parent else {
            return Ok(None);
        };
        let ty = self.il2cpp_type(parent)?;
        if matches!(ty.kind, TYPE_CLASS | TYPE_VALUETYPE | TYPE_OBJECT | TYPE_STRING)
            && (ty.data as u32) < self.type_count()?
        {
            return Ok(Some(ty.data as u32));
        }
        if ty.kind == TYPE_GENERICINST {
            return Ok(Some(self.generic_class(ty.data as u32)?.0));
        }
        Ok(None)
    }
}
