//! 从序列化方法（WriteTo / MergeFrom / ReadFrom / cctor）的机器码里恢复字段号与 wire type。
//!
//! 逐行对照原 Python 原型 `serializers.py`；这里只做静态分析，不依赖运行时。
//! 识别依据：IL2CPP 生成的序列化代码会把 `tag` 立即数写进数组缓冲区
//! （`mov byte ptr [rcx+rdx+0x20], imm`，imm 为 varint 字节），读取侧则用
//! `cmp reg, imm` 逐个比较 tag。

use std::collections::{HashMap, HashSet};

use crate::binary::Binary;
use crate::disasm::Disassembler;
use crate::opstr::{parse_operands, Op, Reg};
use crate::pe::FuncMap;

pub const WIRE_TYPES: [u8; 4] = [0, 1, 2, 5];
pub const ARRAY_DATA: i64 = 0x20;

pub fn valid_tag(tag: u32) -> bool {
    tag >> 3 > 0 && WIRE_TYPES.contains(&((tag & 7) as u8)) && tag < (1 << 29)
}

/// 序列化代码里 tag 以 varint 形式逐字节写入，拼回完整 tag。
pub fn varint_value(bs: &[u8]) -> Option<u32> {
    let mut v: u64 = 0;
    let mut shift = 0u32;
    for &b in bs {
        v |= ((b & 0x7F) as u64) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            return Some(v as u32);
        }
    }
    None
}

fn field_window(d: i64) -> bool {
    (0x10..0x4000).contains(&d)
}

/// 一次字段访问：tag、字段偏移、来源、类信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub tag: u32,
    pub offset: Option<i64>,
    pub source: &'static str,
    pub klass: Option<usize>,
    pub alternative: Option<i64>,
    pub factory: Option<u32>,
}

/// 一条已解码的指令（操作数已结构化）。
#[derive(Clone)]
pub struct I {
    pub address: u64,
    pub size: u8,
    pub mnemonic: String,
    pub ops: Vec<Op>,
}

fn imm(op: &Op) -> Option<i64> {
    op.imm()
}

fn is_tag_store(i: &I) -> bool {
    i.mnemonic == "mov"
        && i.ops.len() == 2
        && matches!(&i.ops[0], Op::Mem(m) if m.size == 1 && m.disp == ARRAY_DATA && m.index.is_some())
        && imm(&i.ops[1]).is_some()
}

fn is_tag_cmp(i: &I) -> bool {
    i.mnemonic == "cmp"
        && i.ops.len() == 2
        && matches!(i.ops[0], Op::Reg(..))
        && imm(&i.ops[1]).is_some_and(|v| valid_tag(v as u32))
}

fn direct_jump(i: &I) -> Option<u64> {
    if i.mnemonic.starts_with('j') {
        if let Some(v) = i.ops.first().and_then(imm) {
            return Some(v as u64);
        }
    }
    None
}

/// 序列化函数分析器。
pub struct Serializers<'a> {
    bin: &'a Binary,
    funcs: FuncMap,
    dis: Disassembler,
    klass_of: Box<dyn Fn(u64) -> Option<usize> + 'a>,
    alias: HashMap<Reg, i64>,
}

impl<'a> Serializers<'a> {
    pub fn new(bin: &'a Binary, funcs: FuncMap, klass_of: impl Fn(u64) -> Option<usize> + 'a) -> Result<Self, String> {
        Ok(Self {
            bin,
            funcs,
            dis: Disassembler::new()?,
            klass_of: Box::new(klass_of),
            alias: HashMap::new(),
        })
    }

    fn decode(&self, rva: u32, bytes: &[u8]) -> Result<Vec<I>, String> {
        let insns = self.dis.disasm(bytes, self.bin.base + rva as u64, 0)?;
        Ok(insns
            .into_iter()
            .map(|i| I {
                address: i.address,
                size: i.size,
                ops: parse_operands(&i.mnemonic, &i.op_str),
                mnemonic: i.mnemonic,
            })
            .collect())
    }

    /// 取整个函数的指令（`limit` 限制最大字节数）。
    pub fn instructions(&self, rva: u32, limit: u32) -> Result<Vec<I>, String> {
        let begin = match self.funcs.of(rva) {
            Some(b) if b == rva => b,
            _ => return Ok(Vec::new()),
        };
        let end = self.funcs.end(begin).min(rva.saturating_add(limit));
        if end <= rva {
            return Ok(Vec::new());
        }
        let bytes = self.bin.read(rva, (end - rva) as usize)?;
        self.decode(rva, bytes)
    }

    /// 廉价预判：函数体里是否出现 tag 写入/比较的特征字节。
    pub fn looks_like_serializer(&self, rva: u32) -> Result<bool, String> {
        let begin = match self.funcs.of(rva) {
            Some(b) if b == rva => b,
            _ => return Ok(false),
        };
        let end = self.funcs.end(begin).min(rva.saturating_add(0x8000));
        if end <= rva {
            return Ok(false);
        }
        let raw = self.bin.read(rva, (end - rva) as usize)?;
        Ok(tag_store_in(raw) || tag_cmp_in(raw))
    }

    /// `mov eax, imm16; ret` / `mov eax, imm32; ret` 这类小 getter。
    pub fn u16_constant(&self, rva: u32) -> Option<u32> {
        let b = self.bin.read(rva, 6).ok()?;
        if b.len() == 6 && b[0] == 0x66 && b[1] == 0xB8 && b[4] == 0xC3 {
            return Some(u16::from_le_bytes([b[2], b[3]]) as u32);
        }
        if b.len() >= 6 && b[0] == 0xB8 && b[5] == 0xC3 {
            return Some(u32::from_le_bytes([b[1], b[2], b[3], b[4]]));
        }
        None
    }

    /// getter 里读 `[rcx + disp]` 的字段偏移。
    pub fn getter_offset(&self, rva: u32) -> Option<i64> {
        let bytes = self.bin.read(rva, 24).ok()?;
        let ins = self.decode(rva, bytes).ok()?;
        for (n, i) in ins.iter().enumerate() {
            if n == 3 || i.mnemonic == "ret" {
                break;
            }
            if i.mnemonic.starts_with("mov") {
                for o in &i.ops {
                    if let Op::Mem(m) = o {
                        if m.index.is_none() && m.base == Some(Reg::Rcx) && m.disp > 0 {
                            return Some(m.disp);
                        }
                    }
                }
            }
        }
        None
    }

    /// 静态构造函数里 `mov [static_off], tag` 的 tag 映射（字段号来自常量）。
    pub fn codec_tags(
        &self,
        cctor: u32,
        static_offsets: &HashSet<i64>,
    ) -> Result<HashMap<i64, (u32, Option<u32>)>, String> {
        let ins = self.instructions(cctor, 0x8000)?;
        let mut out = HashMap::new();
        let mut last: Option<u32> = None;
        let mut factory: Option<u32> = None;
        for i in &ins {
            let ops = &i.ops;
            if i.mnemonic == "call" && last.is_some() && factory.is_none() && !ops.is_empty() && imm(&ops[0]).is_some()
            {
                factory = Some((imm(&ops[0]).unwrap() - self.bin.base as i64) as u32);
                continue;
            }
            if i.mnemonic != "mov" || ops.len() != 2 {
                continue;
            }
            if let Some(v) = imm(&ops[1]) {
                let tag = v as u32;
                let good_dst = match &ops[0] {
                    Op::Reg(r, _) => matches!(r, Reg::Rcx | Reg::Rdx | Reg::R8 | Reg::R9),
                    Op::Mem(m) => m.size == 4,
                    _ => false,
                };
                if valid_tag(tag) && good_dst {
                    if last.is_none() || !matches!(ops[0], Op::Mem(_)) {
                        factory = None;
                    }
                    last = Some(tag);
                }
            } else if let (Op::Mem(m), Op::Reg(..)) = (&ops[0], &ops[1]) {
                if static_offsets.contains(&m.disp) {
                    if let Some(l) = last {
                        out.insert(m.disp, (l, factory));
                    }
                    last = None;
                    factory = None;
                }
            }
        }
        Ok(out)
    }

    /// WriteTo 里写出的字段。
    pub fn writes(&mut self, rva: u32, codecs: &HashMap<i64, (u32, Option<u32>)>) -> Result<Vec<Access>, String> {
        let ins = self.instructions(rva, 0x8000)?;
        let mut this = entry_this(&ins);
        self.alias = aliases(&ins, &this);
        let preds = predecessors(&ins);
        let mut out = Vec::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut last: Option<i64> = None;
        for (n, i) in ins.iter().enumerate() {
            let ops = &i.ops;
            if !codecs.is_empty() && i.mnemonic == "mov" && ops.len() == 2 {
                if let Op::Mem(m) = &ops[1] {
                    if let Some(&(tag, factory)) = codecs.get(&m.disp) {
                        let base_in_this = m.base.is_some_and(|b| this.contains(&b));
                        if !base_in_this {
                            out.push(Access {
                                tag,
                                offset: last,
                                source: "codec",
                                klass: None,
                                alternative: None,
                                factory,
                            });
                            retarget(i, &mut this);
                            continue;
                        }
                    }
                }
            }
            if is_tag_store(i) {
                pending.push((imm(&ops[1]).unwrap() & 0xFF) as u8);
                if pending.last().unwrap() & 0x80 != 0 {
                    continue;
                }
                let tag = varint_value(&pending);
                pending.clear();
                let tag = match tag {
                    Some(t) if valid_tag(t) => t,
                    _ => continue,
                };
                let after = ins[n + 1..(n + 14).min(ins.len())]
                    .iter()
                    .find_map(|j| self.field_access(j, &this));
                let before = self.access_before(&ins, n, &this, &preds, 0, &mut 60);
                if let Some(b) = before {
                    last = Some(b);
                }
                let (first, second) = match after {
                    Some(a) => (Some(a), last),
                    None => (last, None),
                };
                let klass = self.first_klass(&ins[(n + 1).min(ins.len())..(n + 40).min(ins.len())]);
                out.push(Access {
                    tag,
                    offset: first,
                    source: "write",
                    klass,
                    alternative: if second != first { second } else { None },
                    factory: None,
                });
                continue;
            }
            if let Some(off) = self.field_access(i, &this) {
                last = Some(off);
            }
            retarget(i, &mut this);
        }
        Ok(out)
    }

    /// MergeFrom / ReadFrom 里读取的字段。
    pub fn reads(&mut self, rva: u32) -> Result<Vec<Access>, String> {
        let ins = self.instructions(rva, 0x8000)?;
        let this = entry_this(&ins);
        self.alias = aliases(&ins, &this);
        let at: HashMap<u64, usize> = ins.iter().enumerate().map(|(n, i)| (i.address, n)).collect();
        let mut out = Vec::new();
        for n in 0..ins.len().saturating_sub(1) {
            let i = &ins[n];
            if !is_tag_cmp(i) {
                continue;
            }
            let tag = imm(&i.ops[1]).unwrap() as u32;
            let j = &ins[n + 1];
            let target = if j.mnemonic == "je" {
                match j.ops.first().and_then(imm) {
                    Some(v) => v,
                    None => continue,
                }
            } else if j.mnemonic == "jne" && n + 2 < ins.len() {
                ins[n + 2].address as i64
            } else {
                continue;
            };
            out.push(self.case(&ins, &at, &this, tag, target as u64));
        }
        out.extend(self.jump_tables(&ins, &at, &this));
        out.extend(self.range_cases(&ins, &at, &this));
        Ok(out)
    }

    /// 读取侧按 case 常量分派时，每个 case 对应的类。
    pub fn case_klasses(&mut self, rva: u32, case_offset: i64) -> Result<HashMap<i64, usize>, String> {
        let ins = self.instructions(rva, 0x8000)?;
        let this = entry_this(&ins);
        let at: HashMap<u64, usize> = ins.iter().enumerate().map(|(n, i)| (i.address, n)).collect();
        let mut out = HashMap::new();
        for n in 0..ins.len().saturating_sub(1) {
            let i = &ins[n];
            if i.mnemonic != "cmp" || i.ops.len() != 2 {
                continue;
            }
            let (m, v) = match (&i.ops[0], &i.ops[1]) {
                (Op::Mem(m), Op::Imm(v)) => (m, *v),
                _ => continue,
            };
            if m.disp != case_offset || m.base.is_none_or(|b| !this.contains(&b)) {
                continue;
            }
            let j = &ins[n + 1];
            let target = if j.mnemonic == "je" {
                match j.ops.first().and_then(imm) {
                    Some(t) => t as u64,
                    None => continue,
                }
            } else if j.mnemonic == "jne" && n + 2 < ins.len() {
                ins[n + 2].address
            } else {
                continue;
            };
            if let Some(k) = self.follow_klass(&ins, &at, target, 0) {
                out.entry(v).or_insert(k);
            }
        }
        Ok(out)
    }

    fn case(&self, ins: &[I], at: &HashMap<u64, usize>, this: &HashSet<Reg>, tag: u32, address: u64) -> Access {
        Access {
            tag,
            offset: self.follow(ins, at, address, this, 0),
            source: "read",
            klass: self.follow_klass(ins, at, address, 0),
            alternative: None,
            factory: None,
        }
    }

    fn range_cases(&self, ins: &[I], at: &HashMap<u64, usize>, this: &HashSet<Reg>) -> Vec<Access> {
        let mut out = Vec::new();
        for n in 0..ins.len().saturating_sub(3) {
            let i = &ins[n];
            if !matches!(i.mnemonic.as_str(), "add" | "sub") || i.ops.len() != 2 {
                continue;
            }
            let (reg, immv) = match (&i.ops[0], &i.ops[1]) {
                (Op::Reg(r, 4), Op::Imm(v)) => (*r, *v),
                _ => continue,
            };
            let bias = if i.mnemonic == "add" { immv } else { -immv };
            let cmp = &ins[n + 1];
            let branch = &ins[n + 2];
            if cmp.mnemonic != "cmp" || cmp.ops.len() != 2 {
                continue;
            }
            let bound = match (&cmp.ops[0], &cmp.ops[1]) {
                (Op::Reg(r, _), Op::Imm(v)) if *r == reg => (*v as u64) & 0xFFFF_FFFF,
                _ => continue,
            };
            let (kind, body_is_target) = match branch.mnemonic.as_str() {
                "ja" => (true, true),
                "jbe" => (true, false),
                "jae" => (false, true),
                "jb" => (false, false),
                _ => continue,
            };
            let low = if kind { bound + 1 } else { bound };
            if (1u64 << 32).saturating_sub(low) > 8 {
                continue;
            }
            let target = if body_is_target {
                match branch.ops.first().and_then(imm) {
                    Some(t) => t as u64,
                    None => continue,
                }
            } else {
                ins[n + 3].address
            };
            let mut tags = Vec::new();
            for v in low..(1u64 << 32) {
                let t = (v as i64 - bias) as u32;
                tags.push(t);
            }
            if !tags.iter().all(|&t| valid_tag(t)) {
                continue;
            }
            let first_group = tags.first().map(|t| t >> 3);
            if tags.iter().any(|t| Some(t >> 3) != first_group) {
                continue;
            }
            for t in tags {
                out.push(self.case(ins, at, this, t, target));
            }
        }
        out
    }

    fn jump_tables(&self, ins: &[I], at: &HashMap<u64, usize>, this: &HashSet<Reg>) -> Vec<Access> {
        let mut out = Vec::new();
        let mut tables: HashMap<Reg, i64> = HashMap::new();
        for i in ins {
            if i.mnemonic == "lea" && i.ops.len() == 2 {
                if let (Op::Reg(r, _), Op::Mem(m)) = (&i.ops[0], &i.ops[1]) {
                    if m.base == Some(Reg::Rip) {
                        tables.insert(*r, i.address as i64 + i.size as i64 + m.disp - self.bin.base as i64);
                    }
                }
            }
        }
        for (n, i) in ins.iter().enumerate() {
            if matches!(i.mnemonic.as_str(), "rol" | "ror") && i.ops.len() == 2 {
                if let (Op::Reg(_, 4), Op::Imm(v)) = (&i.ops[0], &i.ops[1]) {
                    let shift = if i.mnemonic == "rol" { 32 - v } else { *v };
                    if (3..=10).contains(&shift) {
                        out.extend(self.table_cases(ins, n, shift as u32, &tables, at, this));
                    }
                }
            } else if i.mnemonic == "cmp" && i.ops.len() == 2 {
                if let (Op::Reg(..), Op::Imm(_)) = (&i.ops[0], &i.ops[1]) {
                    let next_ja = ins.get(n + 1).is_some_and(|j| j.mnemonic == "ja");
                    let has_movsxd = ins[n + 2..(n + 5).min(ins.len())]
                        .iter()
                        .any(|j| j.mnemonic == "movsxd");
                    let prev_rot = ins[n.saturating_sub(2)..n]
                        .iter()
                        .any(|j| matches!(j.mnemonic.as_str(), "rol" | "ror"));
                    if next_ja && has_movsxd && !prev_rot {
                        let start = n.saturating_sub(1);
                        out.extend(self.table_cases(ins, start, 0, &tables, at, this));
                    }
                }
            }
        }
        out
    }

    fn table_cases(
        &self,
        ins: &[I],
        n: usize,
        shift: u32,
        tables: &HashMap<Reg, i64>,
        at: &HashMap<u64, usize>,
        this: &HashSet<Reg>,
    ) -> Vec<Access> {
        let window = &ins[(n + 1).min(ins.len())..(n + 8).min(ins.len())];
        let bound = window
            .iter()
            .find(|j| j.mnemonic == "cmp" && j.ops.get(1).and_then(imm).is_some());
        let skip = window.iter().find(|j| j.mnemonic == "ja");
        let load = window
            .iter()
            .find(|j| j.mnemonic == "movsxd" && matches!(j.ops.get(1), Some(Op::Mem(m)) if m.scale == 4));
        let (bound, skip, load) = match (bound, skip, load) {
            (Some(b), Some(s), Some(l)) => (b, s, l),
            _ => return Vec::new(),
        };
        let mem = match load.ops.get(1) {
            Some(Op::Mem(m)) if m.base.is_some() => m,
            _ => return Vec::new(),
        };
        let table = match tables.get(&mem.base.unwrap()) {
            Some(t) => *t,
            None => return Vec::new(),
        };
        let default = skip.ops.first().and_then(imm).unwrap_or(0) - self.bin.base as i64;
        let max = bound.ops.get(1).and_then(imm).unwrap_or(0);
        let mut out = Vec::new();
        for index in 1..=max {
            let tag = (index as u32) << shift;
            if !valid_tag(tag) {
                continue;
            }
            let off = table + 4 * index;
            if off < 0 {
                continue;
            }
            let rel = match self.bin.u32(off as u32) {
                Ok(v) => v as i32 as i64,
                Err(_) => continue,
            };
            let target = table + rel;
            if target != default {
                out.push(self.case(ins, at, this, tag, (target + self.bin.base as i64) as u64));
            }
        }
        out
    }

    fn field_access(&self, i: &I, this: &HashSet<Reg>) -> Option<i64> {
        for o in &i.ops {
            if let Op::Mem(m) = o {
                if m.index.is_none() {
                    if let Some(base) = m.base {
                        if this.contains(&base) && field_window(m.disp) {
                            return Some(m.disp);
                        }
                        if let Some(a) = self.alias.get(&base) {
                            return Some(a + m.disp);
                        }
                    }
                }
            }
        }
        if !self.alias.is_empty() && i.mnemonic != "lea" {
            let start = if i.mnemonic == "mov" { 1 } else { 0 };
            for o in i.ops.iter().skip(start) {
                if let Op::Reg(r, _) = o {
                    if let Some(a) = self.alias.get(r) {
                        return Some(*a);
                    }
                }
            }
        }
        None
    }

    fn klass(&self, i: &I) -> Option<usize> {
        for o in &i.ops {
            if let Op::Mem(m) = o {
                if m.base == Some(Reg::Rip) {
                    let addr = i.address as i64 + i.size as i64 + m.disp - self.bin.base as i64;
                    return (self.klass_of)(addr as u64);
                }
            }
        }
        None
    }

    fn first_klass(&self, ins: &[I]) -> Option<usize> {
        for i in ins {
            if is_tag_store(i) || i.mnemonic == "ret" {
                return None;
            }
            if let Some(k) = self.klass(i) {
                return Some(k);
            }
        }
        None
    }

    fn access_before(
        &self,
        ins: &[I],
        n: usize,
        this: &HashSet<Reg>,
        preds: &HashMap<u64, Vec<usize>>,
        depth: usize,
        budget: &mut u32,
    ) -> Option<i64> {
        let mut k = n as isize - 1;
        while k >= 0 && *budget > 0 {
            *budget -= 1;
            let i = &ins[k as usize];
            if i.mnemonic == "jmp" || i.mnemonic == "ret" || is_tag_store(i) {
                break;
            }
            if let Some(off) = self.field_access(i, this) {
                return Some(off);
            }
            if depth < 3 {
                if let Some(ps) = preds.get(&i.address) {
                    for &p in ps {
                        if let Some(hit) = self.access_before(ins, p + 1, this, preds, depth + 1, budget) {
                            return Some(hit);
                        }
                    }
                }
            }
            k -= 1;
        }
        let k = k.max(-1);
        if k >= 0 && (k as usize + 1) < ins.len() && depth < 3 {
            if let Some(ps) = preds.get(&ins[k as usize + 1].address) {
                for &p in ps {
                    if let Some(hit) = self.access_before(ins, p + 1, this, preds, depth + 1, budget) {
                        return Some(hit);
                    }
                }
            }
        }
        None
    }

    fn follow(
        &self,
        ins: &[I],
        at: &HashMap<u64, usize>,
        address: u64,
        this: &HashSet<Reg>,
        depth: usize,
    ) -> Option<i64> {
        let start = *at.get(&address)?;
        if depth > 3 {
            return None;
        }
        let mut this = this.clone();
        for i in &ins[start..(start + 48).min(ins.len())] {
            if is_tag_cmp(i) {
                return None;
            }
            if let Some(off) = self.field_access(i, &this) {
                return Some(off);
            }
            retarget(i, &mut this);
            if i.mnemonic == "jmp" {
                if let Some(t) = i.ops.first().and_then(imm) {
                    return self.follow(ins, at, t as u64, &this, depth + 1);
                }
            }
            if i.mnemonic == "ret" {
                return None;
            }
        }
        None
    }

    fn follow_klass(&self, ins: &[I], at: &HashMap<u64, usize>, address: u64, depth: usize) -> Option<usize> {
        let start = *at.get(&address)?;
        if depth > 3 {
            return None;
        }
        for i in &ins[start..(start + 48).min(ins.len())] {
            if let Some(k) = self.klass(i) {
                return Some(k);
            }
            if i.mnemonic == "jmp" {
                if let Some(t) = i.ops.first().and_then(imm) {
                    return self.follow_klass(ins, at, t as u64, depth + 1);
                }
            }
            if i.mnemonic == "ret" || is_tag_cmp(i) {
                return None;
            }
        }
        None
    }
}

fn entry_this(ins: &[I]) -> HashSet<Reg> {
    let mut this = HashSet::from([Reg::Rcx]);
    for i in ins.iter().take(16) {
        if i.mnemonic == "mov" && i.ops.len() == 2 {
            if let (Op::Reg(dst, 8), Op::Reg(src, _)) = (&i.ops[0], &i.ops[1]) {
                if this.contains(src) {
                    this.insert(*dst);
                }
            }
        }
    }
    this
}

fn aliases(ins: &[I], this: &HashSet<Reg>) -> HashMap<Reg, i64> {
    let mut out = HashMap::new();
    for i in ins {
        if i.mnemonic == "lea" && i.ops.len() == 2 {
            if let (Op::Reg(dst, _), Op::Mem(m)) = (&i.ops[0], &i.ops[1]) {
                if m.index.is_none() && m.base.is_some_and(|b| this.contains(&b)) && field_window(m.disp) {
                    out.insert(*dst, m.disp);
                }
            }
        }
    }
    out
}

fn retarget(i: &I, this: &mut HashSet<Reg>) {
    let dst = match i.ops.first() {
        Some(Op::Reg(r, _)) => *r,
        _ => return,
    };
    if matches!(i.mnemonic.as_str(), "cmp" | "test" | "push" | "pop") || i.mnemonic.starts_with('j') {
        return;
    }
    if i.mnemonic == "mov" && i.ops.len() == 2 {
        if let (Op::Reg(_, 8), Op::Reg(src, _)) = (&i.ops[0], &i.ops[1]) {
            if this.contains(src) {
                this.insert(dst);
                return;
            }
        }
    }
    this.remove(&dst);
}

fn predecessors(ins: &[I]) -> HashMap<u64, Vec<usize>> {
    let mut out: HashMap<u64, Vec<usize>> = HashMap::new();
    for (n, i) in ins.iter().enumerate() {
        if let Some(t) = direct_jump(i) {
            out.entry(t).or_default().push(n);
        }
    }
    out
}

fn tag_store_in(raw: &[u8]) -> bool {
    raw.windows(4).any(|w| w[0] == 0xC6 && w[1] == 0x44 && w[3] == 0x20)
}

fn tag_cmp_in(raw: &[u8]) -> bool {
    // 对应原型的 TAG_CMP 正则：`83 f8/f9/fa`、`81 f8/f9/fa`、以及单独的 `3d`。
    // 单独的 `3d`（cmp eax, imm32）在原实现里就是「任意 0x3D 字节」，这里保持同样语义。
    raw.windows(2)
        .any(|w| matches!(w[0], 0x83 | 0x81) && matches!(w[1], 0xF8..=0xFA))
        || raw.contains(&0x3D)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_validity() {
        assert!(valid_tag(8)); // field 1, varint
        assert!(valid_tag(0x2A)); // field 5, len
        assert!(!valid_tag(0));
        assert!(!valid_tag(3)); // wire type 3 非法
        assert!(!valid_tag(1 << 30));
    }

    #[test]
    fn varints() {
        assert_eq!(varint_value(&[0x08]), Some(8));
        assert_eq!(varint_value(&[0xAC, 0x02]), Some(300));
        assert_eq!(varint_value(&[0x80]), None);
    }

    #[test]
    fn field_window_bounds() {
        assert!(field_window(0x10));
        assert!(!field_window(0x0F));
        assert!(!field_window(0x4000));
    }
}
