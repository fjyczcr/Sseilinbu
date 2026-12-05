//! 全部逻辑都是静态文件解析：读 PE、读 global/startup-metadata.dat、在符号机上跑少量
//! 初始化代码，最后拼出与原型等价的 keys JSON。不依赖任何外部 crate。

#![allow(clippy::type_complexity)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;
use std::rc::Rc;

use crate::binary::Binary;
use crate::chain;
use crate::exprs::{self, HArg, HStep};
use crate::json::Json;
use crate::keys::Keys;
use crate::metadata::{Metadata, M32};
use crate::pe::Section;
use crate::x86sym::{self, Event, Expr, Machine, State, Step as LStep, StepArg};

// ---------------------------------------------------------------- 常量

/// Il2CppType 的 kind 合法区间。
const TYPE_KIND_MIN: u8 = 0x01;
const TYPE_KIND_MAX: u8 = 0x1E;

/// (记录大小, kind 字段偏移)。
const TYPE_LAYOUTS: [(u64, u8); 2] = [(16, 10), (8, 6)];

const USAGE_KINDS: [(u32, &str); 5] = [
    (1, "type_info"),
    (3, "method"),
    (4, "field"),
    (5, "string_literal"),
    (6, "method_ref"),
];

const M64: u64 = u64::MAX;

fn usage_kind(kind: u32) -> Option<&'static str> {
    USAGE_KINDS.iter().find(|(k, _)| *k == kind).map(|(_, n)| *n)
}

/// 对应原型的 `IDENT`：类型名/成员名是否像个标识符。
fn is_ident(s: &str) -> bool {
    let mut it = s.chars();
    match it.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '<' => {}
        _ => return false,
    }
    it.all(|c| {
        c.is_alphanumeric()
            || matches!(
                c,
                '_' | '<' | '>' | '`' | '.' | '$' | '|' | '=' | ',' | '-' | '[' | ']' | ' '
            )
    })
}

fn hexs(v: u64) -> Json {
    Json::Str(format!("0x{v:x}"))
}

fn num(v: u64) -> Json {
    Json::Int(v as i64)
}

// ---------------------------------------------------------------- 二进制小工具

/// 对应原型 `Binary.read`：越界静默截断（`Pe::read` 会报错，这里要宽松）。
fn read_bytes(exe: &Binary, rva: u32, n: usize) -> &[u8] {
    let buf = &exe.pe.buf;
    match exe.pe.off(rva) {
        Some(off) => {
            let end = off.saturating_add(n).min(buf.len());
            &buf[off..end]
        }
        None => &[],
    }
}

fn le_u64(data: &[u8], pos: usize, n: usize) -> u64 {
    let mut v = 0u64;
    for i in 0..n {
        if let Some(b) = data.get(pos + i) {
            v |= (*b as u64) << (8 * i);
        }
    }
    v
}

fn le_i32(data: &[u8], pos: usize) -> i32 {
    le_u64(data, pos, 4) as u32 as i32
}

fn u64z(exe: &Binary, rva: u32) -> u64 {
    let s = read_bytes(exe, rva, 8);
    le_u64(s, 0, 8)
}
fn section_name(exe: &Binary, rva: u32) -> Option<&str> {
    exe.pe.section_of(rva).map(|s| s.name.as_str())
}

fn find_all(hay: &[u8], pat: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if pat.is_empty() || pat.len() > hay.len() {
        return out;
    }
    let mut i = 0usize;
    while i + pat.len() <= hay.len() {
        if &hay[i..i + pat.len()] == pat {
            out.push(i);
        }
        i += 1;
    }
    out
}

fn exec_sections(exe: &Binary) -> Vec<(&Section, &[u8])> {
    let buf = &exe.pe.buf;
    exe.pe
        .sections
        .iter()
        .filter(|s| s.executable)
        .map(|s| {
            let start = (s.rptr as usize).min(buf.len());
            let end = (s.rptr as usize).saturating_add(s.rsize as usize).min(buf.len());
            (s, &buf[start..end])
        })
        .collect()
}

fn rva_of_file_offset(exe: &Binary, off: usize) -> Option<u32> {
    exe.pe
        .sections
        .iter()
        .find(|s| {
            let start = s.rptr as usize;
            start <= off && off < start.saturating_add(s.rsize as usize)
        })
        .map(|s| s.vaddr + (off as u32 - s.rptr))
}

/// 找 C 字符串（整条 NUL 边界内的字符串必须与 `text` 完全一致）。
fn find_cstrings(exe: &Binary, text: &[u8]) -> Vec<u32> {
    let buf = &exe.pe.buf;
    let mut out = Vec::new();
    for i in find_all(buf, text) {
        let start = buf[..i].iter().rposition(|b| *b == 0).map(|p| p + 1).unwrap_or(0);
        let end = buf[i..]
            .iter()
            .position(|b| *b == 0)
            .map(|p| i + p)
            .unwrap_or(buf.len());
        if buf[start..end] == *text {
            if let Some(rva) = rva_of_file_offset(exe, start) {
                out.push(rva);
            }
        }
    }
    out
}

/// 找 rip 相对寻址某地址的指令（`lea`/`mov`/`cmp` 的 `[rip+disp32]` 形式）。
fn rip_refs(exe: &Binary, target: u32) -> Vec<u32> {
    let mut out = Vec::new();
    for (s, buf) in exec_sections(exe) {
        let mut p = 0usize;
        while p + 3 <= buf.len() {
            let hit = matches!(buf[p], 0x48 | 0x4c)
                && matches!(buf[p + 1], 0x8d | 0x8b | 0x89)
                && matches!(buf[p + 2], 0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d);
            if !hit {
                p += 1;
                continue;
            }
            if p + 7 > buf.len() {
                break;
            }
            let disp = le_i32(buf, p + 3) as i64;
            if s.vaddr as i64 + p as i64 + 7 + disp == target as i64 {
                out.push(s.vaddr + p as u32);
            }
            p += 1;
        }
    }
    out
}

/// 寄存器名归一化到 64 位寄存器（对应原型的 `FULL` 表）。
fn full_reg(name: &str) -> String {
    let low = name.to_ascii_lowercase();
    if matches!(low.as_str(), "ah" | "bh" | "ch" | "dh") {
        return low;
    }
    let fam: &str = match low.as_str() {
        "al" | "ax" | "eax" | "rax" => "rax",
        "bl" | "bx" | "ebx" | "rbx" => "rbx",
        "cl" | "cx" | "ecx" | "rcx" => "rcx",
        "dl" | "dx" | "edx" | "rdx" => "rdx",
        "sil" | "si" | "esi" | "rsi" => "rsi",
        "dil" | "di" | "edi" | "rdi" => "rdi",
        "bpl" | "bp" | "ebp" | "rbp" => "rbp",
        "spl" | "sp" | "esp" | "rsp" => "rsp",
        "eip" | "ip" | "rip" => "rip",
        _ => {
            let b = low.as_bytes();
            if b.len() >= 3 && b[0] == b'r' && b[1].is_ascii_digit() {
                let n = if b[2].is_ascii_digit() { &low[..3] } else { &low[..2] };
                return n.to_string();
            }
            return low;
        }
    };
    fam.to_string()
}

// ---------------------------------------------------------------- 推导状态

#[derive(Debug, Clone)]
pub struct Found {
    pub value: u64,
    pub evidence: String,
}

#[derive(Default)]
pub struct Derivation {
    pub found: BTreeMap<String, Found>,
    pub failures: BTreeMap<String, String>,
    pub globals: BTreeMap<u32, String>,
    pub runtime_init: Option<u32>,
}

impl Derivation {
    pub fn put(&mut self, key: &str, value: u64, evidence: String) {
        self.failures.remove(key);
        self.found.insert(key.to_string(), Found { value, evidence });
    }

    pub fn fail(&mut self, key: &str, why: String) {
        self.failures.insert(key.to_string(), why);
    }

    pub fn get(&self, key: &str) -> Option<&Found> {
        self.found.get(key)
    }
}

/// 一次表读取的观察：在哪个窗口里、读的是哪张表、消费点是谁、原始表达式是什么。
pub struct Obs {
    pub window: u32,
    pub load: exprs::TableLoad,
    pub consumer: String,
    pub target: Expr,
    pub expr: Expr,
}

pub type ObsRef = Rc<Obs>;

/// 表签名：基址符号 + 头槽位 + 头侧链条 + 记录步长。
pub type Sig = (String, i64, Vec<HStep>, u64);

// ---------------------------------------------------------------- 模块级推导

/// 找 MHY 标记：只读数据段里唯一一处 `MHY\0`。
pub fn find_mhy(exe: &Binary, d: &mut Derivation) -> Option<u32> {
    let mut hits: Vec<u32> = Vec::new();
    for s in &exe.pe.sections {
        if s.executable || (s.name != ".rdata" && s.name != "_RDATA") {
            continue;
        }
        let start = (s.rptr as usize).min(exe.pe.buf.len());
        let end = (s.rptr as usize).saturating_add(s.rsize as usize).min(exe.pe.buf.len());
        for p in find_all(&exe.pe.buf[start..end], b"MHY\0") {
            hits.push(s.vaddr + p as u32);
        }
    }
    if hits.len() != 1 {
        d.fail(
            "exe.mhy",
            format!("expected one MHY marker in read-only data, found {}", hits.len()),
        );
        return None;
    }
    d.put(
        "exe.mhy",
        hits[0] as u64,
        "the only MHY marker in read-only data".into(),
    );
    Some(hits[0])
}

/// 找发布 MHY 表的那组 `lea`/`mov` 存根（`48 8d 05 disp 48 89 05 disp`）。
///
/// 返回 `(store_rva, target_rva)` 序列（按扫描顺序），并把 MHY 表地址记进 `d.globals`。
pub fn find_stubs(exe: &Binary, d: &mut Derivation, mhy: u32) -> Vec<(u32, u32)> {
    let mut pairs: Vec<(u32, (u32, u32))> = Vec::new();
    for (s, buf) in exec_sections(exe) {
        let mut p = 0usize;
        while p + 14 <= buf.len() {
            let hit = buf[p] == 0x48
                && buf[p + 1] == 0x8d
                && buf[p + 2] == 0x05
                && buf[p + 7] == 0x48
                && buf[p + 8] == 0x89
                && buf[p + 9] == 0x05;
            if !hit {
                p += 1;
                continue;
            }
            let at = s.vaddr + p as u32;
            let store = (at as i64 + 14 + le_i32(buf, p + 10) as i64) as u32;
            let target = (at as i64 + 7 + le_i32(buf, p + 3) as i64) as u32;
            pairs.push((at, (store, target)));
            p += 1;
        }
    }
    let Some(at) = pairs.iter().find(|(_, (_, t))| *t == mhy).map(|(p, _)| *p) else {
        d.fail("exe.stubs", "no lea/mov stub publishes the MHY table".into());
        return Vec::new();
    };
    let group: Vec<(u32, u32)> = pairs
        .iter()
        .filter(|(p, _)| (*p as i64 - at as i64).abs() <= 0x80)
        .map(|(_, (store, target))| (*store, *target))
        .collect();
    if let Some((store, _)) = group.iter().find(|(_, t)| *t == mhy) {
        d.globals.insert(*store, "MHY".into());
    }
    group
}

/// Il2CppType 记录的大小（16 或 8）；判据是 kind 字段几乎全是 1..0x1F。
pub fn type_layout(exe: &Binary, rva: u32, n: usize) -> Option<u64> {
    for (size, at) in TYPE_LAYOUTS {
        let raw = read_bytes(exe, rva, (size as usize) * n);
        if raw.len() < (size as usize) * n {
            continue;
        }
        let mut kinds = Vec::with_capacity(n);
        for i in 0..n {
            kinds.push(raw[size as usize * i + at as usize]);
        }
        let good = kinds
            .iter()
            .filter(|k| **k >= TYPE_KIND_MIN && **k <= TYPE_KIND_MAX)
            .count();
        let uniq: HashSet<u8> = kinds.iter().copied().collect();
        if (good as f64) > 0.99 * n as f64 && uniq.len() > 8 {
            return Some(size);
        }
    }
    None
}

pub fn looks_like_types(exe: &Binary, rva: u32, n: usize) -> bool {
    type_layout(exe, rva, n).is_some()
}

/// 泛型实例表：`{argc, argv}` 对，argc 在 1..32 且 argv 是 exe 内指针。
pub fn looks_like_generic_insts(exe: &Binary, rva: u32, n: usize) -> bool {
    let raw = read_bytes(exe, rva, 16 * n);
    if raw.len() < 16 * n {
        return false;
    }
    let base = exe.base;
    let mut ok = 0usize;
    for i in 0..n {
        let argc = le_u64(raw, 16 * i, 8);
        let argv = le_u64(raw, 16 * i + 8, 8);
        if (1..=32).contains(&argc) && argv > base && argv < base + 0x4000_0000 {
            ok += 1;
        }
    }
    (ok as f64) > 0.95 * n as f64
}

/// 一段指针数组里连续多少个元素仍指向代码段（遇到第一个非代码指针就停）。
pub fn code_array_length(exe: &Binary, rva: u32, cap: usize) -> usize {
    let code: Vec<(u64, u64)> = exe
        .pe
        .sections
        .iter()
        .filter(|s| s.executable)
        .map(|s| (s.vaddr as u64, s.vaddr as u64 + s.vsize as u64))
        .collect();
    let mut n = 0usize;
    while n < cap {
        let raw = read_bytes(exe, (rva as usize + 8 * n) as u32, 8 * 4096);
        if raw.len() < 8 {
            break;
        }
        let mut stop = None;
        for k in 0..raw.len() / 8 {
            let v = le_u64(raw, 8 * k, 8);
            let inside = v >= exe.base && code.iter().any(|(lo, hi)| v - exe.base >= *lo && v - exe.base < *hi);
            if v != 0 && !inside {
                stop = Some(n + k);
                break;
            }
        }
        if let Some(s) = stop {
            return s;
        }
        n += raw.len() / 8;
    }
    n
}

/// 把存根指向的那几个全局结构分派成 `MREG` / `USAGES` / `CREG`。
pub fn assign_registrations(exe: &Binary, d: &mut Derivation, group: &[(u32, u32)]) {
    let base = exe.base;
    let mut starts: Vec<u32> = group.iter().map(|(_, t)| *t).collect();
    starts.sort_unstable();
    starts.dedup();

    for (store, target) in group {
        if d.globals.get(store).map(|s| s.as_str()) == Some("MHY") {
            continue;
        }
        let end = starts
            .iter()
            .find(|t| **t > *target)
            .copied()
            .unwrap_or_else(|| target.wrapping_add(0x100));
        let limit = (0x100u32).min(end.saturating_sub(*target)) as u64;
        let mut ptrs: Vec<(u64, u32)> = Vec::new();
        let mut off = 0u64;
        while off < limit {
            let v = u64z(exe, target.wrapping_add(off as u32));
            if v > base && v < base + 0x4000_0000 {
                ptrs.push((off, (v - base) as u32));
            }
            off += 8;
        }

        let is_rdata = |p: u32| matches!(section_name(exe, p), Some(".rdata") | Some("_RDATA"));
        let types_at: Vec<u64> = ptrs
            .iter()
            .filter(|(_, p)| is_rdata(*p) && looks_like_types(exe, *p, 2000))
            .map(|(o, _)| *o)
            .collect();
        let data_ptrs: Vec<u64> = ptrs
            .iter()
            .filter(|(_, p)| section_name(exe, *p) == Some(".data"))
            .map(|(o, _)| *o)
            .collect();
        let code_arrays: Vec<(u64, usize)> = ptrs
            .iter()
            .filter(|(o, p)| is_rdata(*p) && !types_at.contains(o))
            .map(|(o, p)| (*o, code_array_length(exe, *p, 2_000_000)))
            .collect();

        if !types_at.is_empty() {
            d.globals.insert(*store, "MREG".into());
            let p0 = ptrs
                .iter()
                .find(|(o, _)| *o == types_at[0])
                .map(|(_, p)| *p)
                .unwrap_or(0);
            d.put(
                "exe.metadata_registration",
                *target as u64,
                format!("struct whose +{:#x} points at Il2CppType records", types_at[0]),
            );
            let size = type_layout(exe, p0, 2000).unwrap_or(16);
            d.put(
                "registration.types",
                types_at[0],
                format!("the pointer whose {size}-byte records carry valid type kinds"),
            );
            d.put(
                "registration.type_size",
                size,
                format!("{size}-byte Il2CppType records"),
            );
            if let Some((off, _)) = ptrs
                .iter()
                .find(|(o, p)| !types_at.contains(o) && looks_like_generic_insts(exe, *p, 200))
            {
                d.put(
                    "registration.generic_insts",
                    *off,
                    "the pointer whose records look like {argc, argv} pairs".into(),
                );
            } else {
                d.fail(
                    "registration.generic_insts",
                    "no pointer looks like generic-instance records".into(),
                );
            }
        } else if data_ptrs.len() >= 4 && !code_arrays.iter().any(|(_, v)| *v > 1000) {
            d.globals.insert(*store, "USAGES".into());
            d.put(
                "exe.metadata_usages",
                *target as u64,
                format!("struct of {} pointers into .data", data_ptrs.len()),
            );
        } else if let Some((off, len)) = code_arrays.iter().copied().max_by_key(|(_, v)| *v) {
            if len > 10000 {
                d.globals.insert(*store, "CREG".into());
                d.put(
                    "exe.code_registration",
                    *target as u64,
                    "struct whose pointer array runs into code".into(),
                );
                d.put(
                    "registration.method_pointers",
                    off,
                    format!("the pointer array with {len} code entries"),
                );
            }
        }
    }
}

/// 在 `Runtime::Init` 里找出 global-metadata 与 header 偏移这两个全局。
pub fn runtime_init(exe: &Binary, d: &mut Derivation, m: &Machine) {
    let mut names: HashMap<u32, &'static str> = HashMap::new();
    for rva in find_cstrings(exe, b"global-metadata.dat") {
        names.insert(rva, "global");
    }
    for rva in find_cstrings(exe, b"startup-metadata.dat") {
        names.insert(rva, "startup");
    }
    let refs: Vec<u32> = names
        .iter()
        .filter(|(_, k)| **k == "global")
        .flat_map(|(rva, _)| rip_refs(exe, *rva))
        .collect();

    for r in refs {
        let Ok(st) = m.run(r, HashMap::new(), 60, &HashMap::new(), None) else {
            continue;
        };
        let mut loads: HashMap<String, Option<&'static str>> = HashMap::new();
        for ev in &st.events {
            if ev.kind != "call" {
                continue;
            }
            if let Some(Expr::Const(v)) = ev.args.get("rcx") {
                if *v <= u32::MAX as u64 {
                    loads.insert(format!("ret_{:x}", ev.rva), names.get(&(*v as u32)).copied());
                }
            }
        }
        let mut hdr: Option<(u32, u64)> = None;
        let mut start: Option<u32> = None;
        for ev in &st.events {
            if ev.kind != "store" {
                continue;
            }
            let (Some(Expr::Const(addr)), Some(value)) = (ev.address.as_ref(), ev.value.as_ref()) else {
                continue;
            };
            match value {
                Expr::Sym(s) => {
                    if loads.get(s).copied().flatten() == Some("startup") {
                        start = Some(*addr as u32);
                    }
                }
                Expr::Op {
                    name, a, b: Some(b), ..
                } if name == "add" => {
                    if let (Expr::Sym(s), Expr::Const(c)) = (&**a, &**b) {
                        if loads.get(s).copied().flatten() == Some("global") {
                            hdr = Some((*addr as u32, *c));
                        }
                    }
                }
                _ => {}
            }
        }
        if let (Some((hdr_rva, offset)), Some(start_rva)) = (hdr, start) {
            d.globals.insert(hdr_rva, "HDR".into());
            d.globals.insert(start_rva, "STARTUP".into());
            d.put(
                "global_header",
                offset,
                format!("Runtime::Init stores global-metadata + {offset:#x} as the header"),
            );
            d.runtime_init = Some(r);
            return;
        }
    }
    d.fail(
        "global_header",
        "Runtime::Init pattern (load both files, offset the global one) not found".into(),
    );
}

// ---------------------------------------------------------------- 观察

/// 把状态里所有「读表」的表达式摘出来。
pub fn observe(state: &State, window: u32) -> Vec<ObsRef> {
    let mut out: Vec<ObsRef> = Vec::new();
    for ev in &state.events {
        let mut items: Vec<(&str, Expr, Expr)> = Vec::new();
        match ev.kind {
            "call" => {
                let target = ev.target.clone().unwrap_or(Expr::Unknown);
                for reg in ["rcx", "rdx", "r8", "r9"] {
                    if let Some(e) = ev.args.get(reg) {
                        items.push(("call", target.clone(), e.clone()));
                    }
                }
            }
            "store" => {
                if let (Some(a), Some(v)) = (ev.address.as_ref(), ev.value.as_ref()) {
                    items.push(("store", a.clone(), v.clone()));
                }
            }
            _ => {}
        }
        for (kind, target, e) in items {
            if e == Expr::Unknown {
                continue;
            }
            for x in x86sym::walk(&e) {
                if x == Expr::Unknown {
                    continue;
                }
                let t = exprs::parse_table_load(&x).or_else(|| exprs::pointer_row(&x));
                if let Some(t) = t {
                    out.push(Rc::new(Obs {
                        window,
                        load: t,
                        consumer: kind.to_string(),
                        target: target.clone(),
                        expr: e.clone(),
                    }));
                }
            }
        }
    }
    out
}

/// 找「从某个已知全局读一次」的指令窗口。
pub fn global_windows(exe: &Binary, d: &Derivation) -> Vec<(u32, usize)> {
    let wanted: HashSet<u32> = d
        .globals
        .iter()
        .filter(|(_, n)| matches!(n.as_str(), "MHY" | "HDR" | "STARTUP"))
        .map(|(rva, _)| *rva)
        .collect();
    let mut out = Vec::new();
    for (s, buf) in exec_sections(exe) {
        if s.name == "il2cpp" {
            continue;
        }
        let mut p = 0usize;
        while p + 3 <= buf.len() {
            let hit = matches!(buf[p], 0x48 | 0x4c)
                && buf[p + 1] == 0x8b
                && matches!(buf[p + 2], 0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d);
            if !hit {
                p += 1;
                continue;
            }
            if p + 7 > buf.len() {
                break;
            }
            let target = s.vaddr as i64 + p as i64 + 7 + le_i32(buf, p + 3) as i64;
            if target >= 0 && wanted.contains(&(target as u32)) {
                out.push((s.vaddr + p as u32, if s.name == ".upx0" { 1500 } else { 200 }));
            }
            p += 1;
        }
    }
    out
}

/// 在这些窗口里各跑几遍符号机，收集所有表读取。
pub fn collect(exe: &Binary, d: &Derivation, m: &Machine) -> Vec<ObsRef> {
    let mut out: Vec<ObsRef> = Vec::new();
    let mut entries: Vec<u32> = Vec::new();
    for (start, steps) in global_windows(exe, d) {
        for with_rcx in [false, true] {
            let mut regs: HashMap<String, Expr> = HashMap::new();
            if with_rcx {
                regs.insert("rcx".into(), x86sym::sym("arg0"));
            }
            let Ok(st) = m.run(start, regs, steps, &HashMap::new(), None) else {
                continue;
            };
            out.extend(observe(&st, start));
        }
        if let Ok(begin) = exe.funcs().map(|f| f.of(start)) {
            if let Some(begin) = begin.filter(|begin| section_name(exe, *begin) == Some(".text")) {
                entries.push(begin);
            }
        }
    }
    entries.sort_unstable();
    entries.dedup();
    for begin in entries {
        for policy in 0..32u64 {
            let mut regs: HashMap<String, Expr> = HashMap::new();
            regs.insert("rcx".into(), x86sym::sym("arg0"));
            regs.insert("rdx".into(), x86sym::sym("arg1"));
            let Ok(st) = m.run(begin, regs, 400, &HashMap::new(), Some(policy)) else {
                continue;
            };
            out.extend(observe(&st, begin));
        }
    }
    out
}

/// 在 `Runtime::Init` 这个函数范围里的所有全局窗口跑一遍。
pub fn sample_function(exe: &Binary, d: &Derivation, m: &Machine, begin: u32) -> Vec<(u32, State)> {
    let end = exe.funcs().map(|f| f.end(begin)).unwrap_or(begin);
    let mut out = Vec::new();
    for (start, _) in global_windows(exe, d) {
        if start >= begin && start < end {
            if let Ok(st) = m.run(start, HashMap::new(), 160, &HashMap::new(), None) {
                out.push((start, st));
            }
        }
    }
    out
}

// ---------------------------------------------------------------- 16 位求解

type Bin16 = fn(u64, u64) -> u64;

fn xor16(a: u64, b: u64) -> u64 {
    (a ^ b) & 0xFFFF
}
fn add16(a: u64, b: u64) -> u64 {
    a.wrapping_add(b) & 0xFFFF
}
fn sub16(a: u64, b: u64) -> u64 {
    a.wrapping_sub(b) & 0xFFFF
}
fn solve_xor(a: u64, b: u64) -> u64 {
    (a ^ b) & 0xFFFF
}
fn solve_add(a: u64, b: u64) -> u64 {
    b.wrapping_sub(a) & 0xFFFF
}
fn solve_sub(a: u64, b: u64) -> u64 {
    a.wrapping_sub(b) & 0xFFFF
}
fn undo_xor(a: u64, b: u64) -> u64 {
    (a ^ b) & 0xFFFF
}
fn undo_add(a: u64, b: u64) -> u64 {
    a.wrapping_sub(b) & 0xFFFF
}
fn undo_sub(a: u64, b: u64) -> u64 {
    a.wrapping_add(b) & 0xFFFF
}

fn op16(name: &str) -> Bin16 {
    match name {
        "add" => add16,
        "sub" => sub16,
        _ => xor16,
    }
}
fn solve16_op(name: &str) -> Bin16 {
    match name {
        "add" => solve_add,
        "sub" => solve_sub,
        _ => solve_xor,
    }
}
fn undo16_op(name: &str) -> Bin16 {
    match name {
        "add" => undo_add,
        "sub" => undo_sub,
        _ => undo_xor,
    }
}

/// (op1, argkind1, op2, argkind2)，argkind 里 "k" 是 key、"c" 是常数。
fn forms16() -> Vec<(String, String, String, String)> {
    let ops = ["xor", "add", "sub"];
    let args = [("k", "c"), ("c", "k")];
    let mut out = Vec::new();
    for o1 in ops {
        for o2 in ops {
            for (a1, a2) in args {
                out.push((o1.to_string(), a1.to_string(), o2.to_string(), a2.to_string()));
            }
        }
    }
    out
}

/// 在 16 位列上解出「访问器名 = 前缀 + 属性名」的置换。
#[allow(clippy::too_many_arguments)]
pub fn solve16(
    data: &[u8],
    base: i64,
    size: u64,
    key_at: &dyn Fn(u32) -> u64,
    at: u64,
    form: &(String, String, String, String),
    samples: &[(u32, String, Vec<String>)],
    prefix: &str,
) -> Option<(u64, f64)> {
    let (o1, a1, o2, a2) = form;
    let raw = |pi: u32| -> u64 {
        let pos = base + size as i64 * pi as i64 + at as i64;
        if pos < 0 {
            return 0;
        }
        le_u64(data, pos as usize, 2)
    };
    let anchors: Vec<&(u32, String, Vec<String>)> = samples
        .iter()
        .filter(|(_, n, names)| names.iter().any(|x| x == &format!("{prefix}{n}")))
        .collect();
    if anchors.len() < 5 {
        return None;
    }
    let (pi, n, names) = anchors[0];
    let k = key_at(*pi) & 0xFFFF;
    let want = names.iter().position(|x| x == &format!("{prefix}{n}"))? as u64;
    let r = raw(*pi);
    let c = if a2 == "c" {
        solve16_op(o2)(op16(o1)(r, k), want)
    } else {
        solve16_op(o1)(r, undo16_op(o2)(want, k))
    };
    let dec = |pi: u32| -> u64 {
        // 关键：每个索引都要用自己的 key（原型在 dec 内部重算 k）
        let k = key_at(pi) & 0xFFFF;
        op16(o2)(
            op16(o1)(raw(pi), if a1 == "k" { k } else { c }),
            if a2 == "k" { k } else { c },
        )
    };
    let mut good = 0usize;
    for (pi, n, names) in &anchors {
        let v = dec(*pi);
        if (v as usize) < names.len() && names[v as usize] == format!("{prefix}{n}") {
            good += 1;
        }
    }
    if std::env::var_os("SG_DEBUG16").is_some() && at == 8 {
        eprintln!(
            "[dbg16] {prefix} form={form:?} anchors={} k={k:#x} r={r:#x} want={want} c={c:#x} good={good} first_dec={:#x}",
            anchors.len(),
            dec(*pi)
        );
    }
    Some((c, good as f64 / anchors.len() as f64))
}

// ---------------------------------------------------------------- keys 规格拼装

/// 线性链的一步：`op(arg)`，宽度 `w`。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Row {
    pub op: String,
    pub arg: Arg,
    pub w: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arg {
    K,
    C(u64),
}

impl Row {
    pub fn c(op: &str, v: u64, w: u32) -> Row {
        Row {
            op: op.to_string(),
            arg: Arg::C(v),
            w,
        }
    }
    pub fn k(op: &str, w: u32) -> Row {
        Row {
            op: op.to_string(),
            arg: Arg::K,
            w,
        }
    }
    pub fn arg_u64(&self) -> Option<u64> {
        match self.arg {
            Arg::C(v) => Some(v),
            Arg::K => None,
        }
    }
}

fn rows_to_json(rows: &[Row]) -> Vec<Json> {
    rows.iter()
        .map(|r| {
            Json::Arr(vec![
                Json::Str(r.op.clone()),
                match r.arg {
                    Arg::C(v) => hexs(v),
                    Arg::K => Json::Str("k".into()),
                },
                num(r.w as u64),
            ])
        })
        .collect()
}

fn hsteps_to_json(steps: &[HStep]) -> Vec<Json> {
    steps
        .iter()
        .map(|s| {
            Json::Arr(vec![
                Json::Str(s.op.clone()),
                match s.arg {
                    HArg::Const(v) => hexs(v),
                    HArg::Key => Json::Str("k".into()),
                },
                num(32),
            ])
        })
        .collect()
}

fn lstep_to_row(s: &LStep) -> Row {
    Row {
        op: s.name.clone(),
        arg: match s.arg {
            StepArg::Const(v) => Arg::C(v),
            StepArg::Key => Arg::K,
        },
        w: s.w as u32,
    }
}

fn linearize_rows(e: &Expr, is_var: &dyn Fn(&Expr) -> bool) -> Result<(Vec<Row>, Vec<Expr>), x86sym::NotAChain> {
    let (steps, extra) = x86sym::linearize(e, &|x: &Expr| is_var(x))?;
    Ok((steps.iter().map(lstep_to_row).collect(), extra))
}

/// `key_spec`：原样保留每一步（含 trunc/sx），参数是 `k` 或 `0x..`。
fn key_spec(key: &[Row]) -> Json {
    Json::Arr(rows_to_json(key))
}

/// `chain_spec`：去 trunc/sx，参数按 `width` 掩码，步子宽度不超过 `width`。
fn chain_spec(at: u64, steps: &[Row], width: u32, nullable: bool, key: Option<Json>) -> Json {
    let mut m = BTreeMap::new();
    m.insert("at".to_string(), hexs(at));
    if width != 32 {
        m.insert("width".to_string(), num(width as u64));
    }
    let mask = if width >= 64 { M64 } else { (1u64 << width) - 1 };
    let mut arr = Vec::new();
    for r in steps {
        if r.op == "trunc" || r.op == "sx" {
            continue;
        }
        arr.push(Json::Arr(vec![
            Json::Str(r.op.clone()),
            match r.arg {
                Arg::C(v) => hexs(v & mask),
                Arg::K => Json::Str("k".into()),
            },
            num(r.w.min(width) as u64),
        ]));
    }
    m.insert("steps".to_string(), Json::Arr(arr));
    if let Some(k) = key {
        m.insert("key".to_string(), k);
    }
    if nullable {
        m.insert("nullable".to_string(), Json::Bool(true));
    }
    Json::Obj(m)
}

// ---------------------------------------------------------------- 草稿模型

#[derive(Clone)]
pub struct HeaderEntry {
    pub slot: u64,
    pub steps: Vec<HStep>,
}

impl HeaderEntry {
    fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("slot".to_string(), hexs(self.slot));
        m.insert("steps".to_string(), Json::Arr(hsteps_to_json(&self.steps)));
        Json::Obj(m)
    }
}

#[derive(Clone, Default)]
pub struct ColumnSpec {
    pub at: u64,
    pub width: Option<u32>,
    pub steps: Vec<Row>,
    pub key: Option<Json>,
    pub nullable: bool,
}

impl ColumnSpec {
    fn at(at: u64) -> ColumnSpec {
        ColumnSpec {
            at,
            ..Default::default()
        }
    }

    fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("at".to_string(), hexs(self.at));
        if let Some(w) = self.width {
            m.insert("width".to_string(), num(w as u64));
        }
        if !self.steps.is_empty() {
            m.insert("steps".to_string(), Json::Arr(rows_to_json(&self.steps)));
        }
        if let Some(k) = &self.key {
            m.insert("key".to_string(), k.clone());
        }
        if self.nullable {
            m.insert("nullable".to_string(), Json::Bool(true));
        }
        Json::Obj(m)
    }
}

#[derive(Clone)]
pub struct TableSpec {
    pub offset: String,
    pub size: u64,
    pub columns: BTreeMap<String, ColumnSpec>,
    pub file: Option<String>,
    pub key: Option<Vec<Row>>,
    pub count: Option<String>,
    pub count_value: Option<u64>,
    pub offset_value: Option<u64>,
}

impl TableSpec {
    fn new(offset: &str, size: u64) -> TableSpec {
        TableSpec {
            offset: offset.to_string(),
            size,
            columns: BTreeMap::new(),
            file: None,
            key: None,
            count: None,
            count_value: None,
            offset_value: None,
        }
    }

    fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("offset".to_string(), Json::Str(self.offset.clone()));
        m.insert("size".to_string(), num(self.size));
        let mut cols = BTreeMap::new();
        for (k, v) in &self.columns {
            cols.insert(k.clone(), v.to_json());
        }
        if !cols.is_empty() {
            m.insert("columns".to_string(), Json::Obj(cols));
        }
        if let Some(f) = &self.file {
            m.insert("file".to_string(), Json::Str(f.clone()));
        }
        if let Some(k) = &self.key {
            m.insert("key".to_string(), key_spec(k));
        }
        if let Some(c) = &self.count {
            m.insert("count".to_string(), Json::Str(c.clone()));
        }
        if let Some(v) = self.count_value {
            m.insert("count_value".to_string(), num(v));
        }
        if let Some(v) = self.offset_value {
            m.insert("offset_value".to_string(), hexs(v));
        }
        Json::Obj(m)
    }
}

#[derive(Clone)]
pub struct StringsSpec {
    pub offset: String,
    pub key: Vec<Row>,
    pub step: u64,
    pub index_masks: Option<Vec<String>>,
}

#[derive(Clone)]
pub struct LiteralsSpec {
    pub data: String,
    pub key: Vec<Row>,
    pub step: u64,
}

#[derive(Clone, Copy)]
pub struct UsageArray {
    pub kind: u32,
    pub at: u64,
}

#[derive(Clone)]
pub struct Draft {
    pub build: String,
    pub global_header: Option<u64>,
    pub exe: BTreeMap<String, u64>,
    pub registration: BTreeMap<String, u64>,
    pub type_size: Option<u64>,
    pub header: BTreeMap<String, HeaderEntry>,
    pub tables: BTreeMap<String, TableSpec>,
    pub strings: Option<StringsSpec>,
    pub usage_arrays: BTreeMap<String, UsageArray>,
    pub literals: Option<LiteralsSpec>,
}

impl Draft {
    pub fn new(build: String, d: &Derivation) -> Draft {
        let mut exe = BTreeMap::new();
        for key in [
            "exe.mhy",
            "exe.code_registration",
            "exe.metadata_registration",
            "exe.metadata_usages",
        ] {
            if let Some(f) = d.found.get(key) {
                exe.insert(key[4..].to_string(), f.value);
            }
        }
        let mut registration = BTreeMap::new();
        for key in [
            "registration.types",
            "registration.generic_insts",
            "registration.method_pointers",
        ] {
            if let Some(f) = d.found.get(key) {
                registration.insert(key[13..].to_string(), f.value);
            }
        }
        let type_size = match d.found.get("registration.type_size") {
            Some(f) if f.value != 16 => Some(f.value),
            _ => None,
        };
        Draft {
            build,
            global_header: d.found.get("global_header").map(|f| f.value),
            exe,
            registration,
            type_size,
            header: BTreeMap::new(),
            tables: BTreeMap::new(),
            strings: None,
            usage_arrays: BTreeMap::new(),
            literals: None,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("build".to_string(), Json::Str(self.build.clone()));
        m.insert(
            "global_header".to_string(),
            match self.global_header {
                Some(v) => hexs(v),
                None => Json::Null,
            },
        );
        let mut exe = BTreeMap::new();
        for (k, v) in &self.exe {
            exe.insert(k.clone(), hexs(*v));
        }
        m.insert("exe".to_string(), Json::Obj(exe));
        let mut reg = BTreeMap::new();
        for (k, v) in &self.registration {
            reg.insert(k.clone(), hexs(*v));
        }
        if let Some(ts) = self.type_size {
            reg.insert("type_size".to_string(), num(ts));
        }
        m.insert("registration".to_string(), Json::Obj(reg));
        let mut header = BTreeMap::new();
        for (k, v) in &self.header {
            header.insert(k.clone(), v.to_json());
        }
        m.insert("header".to_string(), Json::Obj(header));
        let mut tables = BTreeMap::new();
        for (k, v) in &self.tables {
            tables.insert(k.clone(), v.to_json());
        }
        m.insert("tables".to_string(), Json::Obj(tables));
        m.insert("default_data".to_string(), Json::Str("default_data".into()));
        if let Some(s) = &self.strings {
            let mut sm = BTreeMap::new();
            sm.insert("offset".to_string(), Json::Str(s.offset.clone()));
            sm.insert("key".to_string(), key_spec(&s.key));
            sm.insert("step".to_string(), hexs(s.step));
            if let Some(masks) = &s.index_masks {
                sm.insert(
                    "index_masks".to_string(),
                    Json::Arr(masks.iter().map(|x| Json::Str(x.clone())).collect()),
                );
            }
            m.insert("strings".to_string(), Json::Obj(sm));
        }
        if !self.usage_arrays.is_empty() {
            let mut um = BTreeMap::new();
            for (k, v) in &self.usage_arrays {
                let mut em = BTreeMap::new();
                em.insert("kind".to_string(), num(v.kind as u64));
                em.insert("at".to_string(), hexs(v.at));
                um.insert(k.clone(), Json::Obj(em));
            }
            m.insert("usage_arrays".to_string(), Json::Obj(um));
        }
        if let Some(l) = &self.literals {
            let mut lm = BTreeMap::new();
            lm.insert("data".to_string(), Json::Str(l.data.clone()));
            lm.insert("key".to_string(), key_spec(&l.key));
            lm.insert("step".to_string(), hexs(l.step));
            m.insert("literals".to_string(), Json::Obj(lm));
        }
        Json::Obj(m)
    }
}

// ---------------------------------------------------------------- JSON 输出

/// 极简 JSON 序列化（对象键已由 `BTreeMap` 排序，无外部依赖）。
pub fn json_to_string(v: &Json) -> String {
    let mut out = String::new();
    write_json(&mut out, v, 0);
    out.push('\n');
    out
}

fn write_json(out: &mut String, v: &Json, ind: usize) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Int(i) => {
            let _ = write!(out, "{i}");
        }
        Json::Float(f) => {
            let _ = write!(out, "{f}");
        }
        Json::Str(s) => write_json_str(out, s),
        Json::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                push_indent(out, ind + 1);
                write_json(out, it, ind + 1);
            }
            out.push('\n');
            push_indent(out, ind);
            out.push(']');
        }
        Json::Obj(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                push_indent(out, ind + 1);
                write_json_str(out, k);
                out.push_str(": ");
                write_json(out, val, ind + 1);
            }
            out.push('\n');
            push_indent(out, ind);
            out.push('}');
        }
    }
}

fn push_indent(out: &mut String, n: usize) {
    // 与原型的 json.dump(indent=2) 一致：每层 2 个空格
    for _ in 0..(n * 2) {
        out.push(' ');
    }
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------- Builder

#[derive(Clone)]
pub struct ImgRange {
    pub end: u64,
    pub sc: u64,
    pub cc: u64,
    pub start_spec: Json,
    pub count_spec: Json,
}

#[derive(Clone)]
struct LightType {
    index: u32,
    name: String,
    namespace: String,
}

pub struct Builder {
    pub md: Metadata,
    pub d: Derivation,
    pub obs: Vec<ObsRef>,
    pub draft: Draft,
    pub init_states: Vec<(u32, State)>,
    pub types_obs: Vec<ObsRef>,
    pub types_sig: Option<Sig>,
    pub string_fn: Option<u32>,
    pub member_obs: BTreeMap<String, (Sig, Vec<ObsRef>)>,
    pub usage_cases: Vec<(u32, u32, State)>,
    pub image_range_cands: Vec<ImgRange>,
    pub usage_shift: u32,
    pub log: Vec<String>,
    types_cache: Option<Vec<LightType>>,
    dis_cache: std::cell::RefCell<Option<crate::disasm::Disassembler>>,
    type_array_cache: Option<(Vec<u8>, u64)>,
}

impl Builder {
    pub fn new(md: Metadata, d: Derivation, obs: Vec<ObsRef>, draft: Draft, init_states: Vec<(u32, State)>) -> Builder {
        Builder {
            md,
            d,
            obs,
            draft,
            init_states,
            types_obs: Vec::new(),
            types_sig: None,
            string_fn: None,
            member_obs: BTreeMap::new(),
            usage_cases: Vec::new(),
            image_range_cands: Vec::new(),
            usage_shift: 0,
            log: Vec::new(),
            types_cache: None,
            dis_cache: std::cell::RefCell::new(None),
            type_array_cache: None,
        }
    }

    /// 用当前草稿重建 keys 视图（对应原型每次 `self.metadata()`）。
    fn reload(&mut self) -> Result<(), String> {
        let keys = Keys::from_data(self.draft.to_json(), None);
        self.md.reload(keys)
    }

    fn machine(&self) -> Result<Machine<'_>, String> {
        let mut m = Machine::new(&self.md.exe)?;
        m.symbolic_zero = true;
        m.globals = self.d.globals.iter().map(|(k, v)| (*k as u64, v.clone())).collect();
        Ok(m)
    }

    /// 表几何：(数据, 基址, 记录大小)。
    fn geom(&self, table: &str) -> Result<(&[u8], i64, u64), String> {
        let (data, base, size) = self.md.table_geometry(table)?;
        Ok((data, base, size as u64))
    }

    fn raw_u(&self, table: &str, column: u64, width: u32, index: u32) -> Result<u64, String> {
        let (data, base, size) = self.geom(table)?;
        let pos = base + size as i64 * index as i64 + column as i64;
        if pos < 0 {
            return Ok(0);
        }
        Ok(le_u64(data, pos as usize, (width as usize).div_ceil(8)))
    }

    fn raw_u_at(&self, table: &str, column: u64, width: u32, index: u32) -> u64 {
        self.raw_u(table, column, width, index).unwrap_or(0)
    }

    /// 对应原型的 `decoded()`：列 + 链条 + 可选行 key。
    fn decoded_at(
        &self,
        table: &str,
        column: u64,
        width: u32,
        steps: &[Row],
        key: Option<&[Row]>,
        index: u32,
    ) -> Result<u64, String> {
        let raw = self.raw_u(table, column, width, index)?;
        let kf = match key {
            Some(k) => {
                let steps = compile_rows(k)?;
                Some(chain::apply(&steps, index as u64, None, 64) & M32 as u64)
            }
            None => None,
        };
        let fn_steps = compile_rows(steps)?;
        Ok(chain::apply(&fn_steps, raw, kf, 32) & M32 as u64)
    }

    fn header_entry(&mut self, name: &str, slot: u64, steps: &[HStep]) {
        self.draft.header.insert(
            name.to_string(),
            HeaderEntry {
                slot,
                steps: steps.to_vec(),
            },
        );
    }

    fn drop_tables(&mut self, names: &[&str]) {
        for n in names {
            self.draft.header.remove(*n);
            self.draft.tables.remove(*n);
        }
    }

    /// 按签名分组（保持插入顺序，与原型 dict 一致）。
    fn signatures(&self) -> Vec<(Sig, Vec<ObsRef>)> {
        let mut out: Vec<(Sig, Vec<ObsRef>)> = Vec::new();
        for o in &self.obs {
            if o.load.slot < 0 {
                continue;
            }
            let sig: Sig = (
                o.load.base.clone(),
                o.load.slot,
                o.load.header_steps.clone(),
                o.load.stride,
            );
            match out.iter_mut().find(|(s, _)| *s == sig) {
                Some((_, v)) => v.push(o.clone()),
                None => out.push((sig, vec![o.clone()])),
            }
        }
        out
    }

    fn put_table(
        &mut self,
        name: &str,
        sig: &Sig,
        key_steps: Option<Vec<Row>>,
        columns: BTreeMap<String, ColumnSpec>,
        count: Option<&str>,
    ) {
        let (base, slot, hsteps, stride) = sig.clone();
        self.header_entry(name, slot as u64, &hsteps);
        let mut spec = TableSpec::new(name, stride);
        spec.columns = columns;
        if base == "STARTUP" {
            spec.file = Some("startup".into());
        }
        if key_steps.is_some() {
            spec.key = key_steps;
        }
        if let Some(c) = count {
            spec.count = Some(c.to_string());
        }
        self.draft.tables.insert(name.to_string(), spec);
    }

    fn light_types(&mut self) -> Result<Vec<LightType>, String> {
        if self.types_cache.is_none() {
            self.reload()?;
            let has_ns = self
                .draft
                .tables
                .get("types")
                .map(|t| t.columns.contains_key("namespace"))
                .unwrap_or(false);
            let n = self.md.table_count("types")?;
            let mut v = Vec::with_capacity(n as usize);
            for i in 0..n {
                let name = match self.md.column("types", "name", i, None)? {
                    Some(x) => self.md.string(x as u32).unwrap_or_default(),
                    None => String::new(),
                };
                let namespace = if has_ns {
                    match self.md.column("types", "namespace", i, None)? {
                        Some(x) => self.md.string(x as u32).unwrap_or_default(),
                        None => String::new(),
                    }
                } else {
                    String::new()
                };
                v.push(LightType {
                    index: i,
                    name,
                    namespace,
                });
            }
            self.types_cache = Some(v);
        }
        Ok(self.types_cache.as_ref().unwrap().clone())
    }

    fn known(&mut self, ns: &str, name: &str) -> Result<Option<u32>, String> {
        Ok(self
            .light_types()?
            .iter()
            .find(|t| t.namespace == ns && t.name == name)
            .map(|t| t.index))
    }
}

// ---------------------------------------------------------------- 规则推导

type Rule = (Expr, Vec<Row>, Option<Vec<Row>>);

fn compile_rows(rows: &[Row]) -> Result<Vec<chain::Step>, String> {
    chain::compile(&rows_to_json(rows))
}

/// 列规格里的链条：去掉 trunc/sx，参数按 width 掩码，宽度不超过 width。
fn spec_rows(steps: &[Row], width: u32) -> Vec<Row> {
    let mask = if width >= 64 { M64 } else { (1u64 << width) - 1 };
    steps
        .iter()
        .filter(|r| r.op != "trunc" && r.op != "sx")
        .map(|r| Row {
            op: r.op.clone(),
            arg: match r.arg {
                Arg::C(v) => Arg::C(v & mask),
                Arg::K => Arg::K,
            },
            w: r.w.min(width),
        })
        .collect()
}

fn rows_key(steps: &[Row]) -> String {
    let mut s = String::new();
    for r in steps {
        match r.arg {
            Arg::C(v) => {
                let _ = write!(s, "{}:{:#x}:{},", r.op, v, r.w);
            }
            Arg::K => {
                let _ = write!(s, "{}:k:{},", r.op, r.w);
            }
        }
    }
    s
}

fn obs_with(o: &Obs, expr: Expr) -> ObsRef {
    Rc::new(Obs {
        window: o.window,
        load: o.load.clone(),
        consumer: o.consumer.clone(),
        target: o.target.clone(),
        expr,
    })
}

impl Builder {
    fn column_rule(&self, o: &Obs) -> Result<Option<Rule>, String> {
        let Some(top) = exprs::decode_chain(&o.expr, &o.load.load, o.load.index.as_ref()) else {
            return Ok(None);
        };
        let Ok((steps, keys)) = linearize_rows(&top, &|x: &Expr| *x == o.load.load) else {
            return Ok(None);
        };
        let mut key_steps = None;
        if !keys.is_empty() {
            let Some(index) = o.load.index.as_ref() else {
                return Ok(None);
            };
            key_steps = self.key_over_index(&keys[0], index);
            if key_steps.is_none() {
                return Ok(None);
            }
        }
        Ok(Some((top, steps, key_steps)))
    }

    fn key_over_index(&self, key: &Expr, index: &Expr) -> Option<Vec<Row>> {
        let mut tries: Vec<(Expr, Vec<Row>)> = vec![(index.clone(), Vec::new())];
        if let Expr::Op { name, a, b: Some(b), w } = index {
            if name == "add" {
                for (e, c) in [(&**a, &**b), (&**b, &**a)] {
                    if let Expr::Const(v) = c {
                        let m = x86sym::mask(*w);
                        tries.push((e.clone(), vec![Row::c("add", (0u64.wrapping_sub(*v)) & m, *w as u32)]));
                    }
                }
            }
        }
        for (var, head) in tries {
            if let Ok((steps, more)) = linearize_rows(key, &|x: &Expr| *x == var) {
                if more.is_empty() {
                    let mut out = head;
                    out.extend(steps);
                    return Some(out);
                }
            }
        }
        None
    }

    fn table_keys(&self, obs: &[ObsRef]) -> Result<Vec<Vec<Row>>, String> {
        let mut out: Vec<Vec<Row>> = Vec::new();
        for o in obs {
            if let Some((_, _, Some(k))) = self.column_rule(o)? {
                if !out.contains(&k) {
                    out.push(k);
                }
            }
        }
        Ok(out)
    }

    fn rules(&self, obs: &[ObsRef], keys: Option<&[Vec<Row>]>) -> Result<Vec<(ObsRef, Rule)>, String> {
        let keys_owned;
        let keys: &[Vec<Row>] = match keys {
            Some(k) => k,
            None => {
                keys_owned = self.table_keys(obs)?;
                &keys_owned
            }
        };
        let mut out: Vec<(ObsRef, Rule)> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for o in obs {
            let mut cands: Vec<Option<Rule>> = vec![self.column_rule(o)?];
            for k in keys {
                cands.push(self.keyed_rule(o, k)?);
            }
            for r in self.index_copy_rules(o, keys)? {
                cands.push(Some(r));
            }
            for rule in cands.into_iter().flatten() {
                let sig = format!(
                    "{}|{}|{}|{}",
                    o.load.column,
                    o.load.width,
                    rows_key(&rule.1),
                    rule.2.as_ref().map(|k| rows_key(k)).unwrap_or_default()
                );
                if seen.contains(&sig) {
                    continue;
                }
                seen.push(sig);
                out.push((o.clone(), rule));
            }
        }
        out.sort_by_key(|(_, r)| std::cmp::Reverse(r.1.len()));
        Ok(out)
    }

    fn counter_key(&self, e: &Expr, key: &[Row]) -> bool {
        let norm = |steps: &[Row]| -> Vec<Row> {
            steps
                .iter()
                .filter(|r| r.op != "trunc" && r.op != "sx")
                .map(|r| Row {
                    op: r.op.clone(),
                    arg: match r.arg {
                        Arg::C(v) => Arg::C(v & M32 as u64),
                        Arg::K => Arg::K,
                    },
                    w: r.w,
                })
                .collect()
        };
        if key.len() < 2 {
            return false;
        }
        let tail = norm(&key[1..]);
        let vs = exprs::leaves_of(e);
        if tail.len() < 2 || vs.len() != 1 || tail.iter().any(|r| r.arg == Arg::K) {
            return false;
        }
        let v = vs.iter().next().unwrap().clone();
        let Ok((steps, keys)) = linearize_rows(e, &|x: &Expr| *x == v) else {
            return false;
        };
        if !keys.is_empty() {
            return false;
        }
        let s = norm(&steps);
        if s.len() < tail.len() {
            return false;
        }
        let split = s.len() - tail.len();
        s[split..] == tail[..] && s[..split].iter().all(|r| r.op == "mul" || r.op == "add")
    }

    fn keyed_rule(&self, o: &Obs, key: &[Row]) -> Result<Option<Rule>, String> {
        let Some(path) = exprs::path_to(&o.expr, &o.load.load) else {
            return Ok(None);
        };
        let Some(index) = o.load.index.as_ref() else {
            return Ok(None);
        };
        let mut env: Vec<(Expr, Expr)> = Vec::new();
        for parent in &path[..path.len() - 1] {
            let Expr::Op { a, b: Some(b), .. } = parent else {
                continue;
            };
            let sibling = if x86sym::walk(a).contains(&o.load.load) {
                (**b).clone()
            } else {
                (**a).clone()
            };
            if x86sym::walk(&sibling).contains(&o.load.load) {
                continue;
            }
            if self.counter_key(&sibling, key) {
                env.push((sibling, index.clone()));
            }
        }
        if env.is_empty() {
            return Ok(None);
        }
        let substituted = subst_expr(&o.expr, &env);
        let Some((top, steps, _)) = self.column_rule(&obs_with(o, substituted))? else {
            return Ok(None);
        };
        Ok(Some((top, steps, Some(key.to_vec()))))
    }

    fn linear_split(steps: &[Row]) -> (u64, Vec<Row>, Vec<Row>) {
        let norm: Vec<Row> = steps
            .iter()
            .filter(|r| r.op != "trunc" && r.op != "sx")
            .map(|r| Row {
                op: r.op.clone(),
                arg: match r.arg {
                    Arg::C(v) => Arg::C(v),
                    Arg::K => Arg::C(0),
                },
                w: r.w,
            })
            .collect();
        let n = norm
            .iter()
            .position(|r| r.op != "mul" && r.op != "add")
            .unwrap_or(norm.len());
        let mut mul = 1u64;
        for r in &norm[..n] {
            if r.op == "mul" {
                if let Arg::C(v) = r.arg {
                    mul = mul.wrapping_mul(v) & M32 as u64;
                }
            }
        }
        (mul, norm[..n].to_vec(), norm[n..].to_vec())
    }

    fn index_copy_rule(&self, o: &Obs) -> Result<Option<Rule>, String> {
        let Some(path) = exprs::path_to(&o.expr, &o.load.load) else {
            return Ok(None);
        };
        let Some(index) = o.load.index.as_ref() else {
            return Ok(None);
        };
        let index_leaves = exprs::leaves_of(index);
        for parent in &path[..path.len() - 1] {
            let Expr::Op { a, b: Some(b), .. } = parent else {
                continue;
            };
            let sibling = if x86sym::walk(a).contains(&o.load.load) {
                (**b).clone()
            } else {
                (**a).clone()
            };
            if x86sym::walk(&sibling).contains(&o.load.load) || matches!(sibling, Expr::Const(_)) {
                continue;
            }
            let vs = exprs::leaves_of(&sibling);
            if vs.len() != 1 {
                continue;
            }
            let leaf = vs.iter().next().unwrap().clone();
            if !matches!(leaf, Expr::Sym(_)) {
                continue;
            }
            let one: HashSet<Expr> = [leaf.clone()].into_iter().collect();
            if one == index_leaves {
                continue;
            }
            let subst_sibling = subst_expr(&sibling, &[(leaf.clone(), index.clone())]);
            let Ok((ksteps, more)) = linearize_rows(&subst_sibling, &|x: &Expr| *x == *index) else {
                continue;
            };
            if !more.is_empty() || !ksteps.iter().any(|r| r.op == "mul") {
                continue;
            }
            let sub_expr = subst_expr(&o.expr, &[(sibling.clone(), index.clone())]);
            if let Some((top, steps, _)) = self.column_rule(&obs_with(o, sub_expr))? {
                return Ok(Some((top, steps, Some(ksteps))));
            }
        }
        Ok(None)
    }

    fn index_copy_rules(&self, o: &Obs, keys: &[Vec<Row>]) -> Result<Vec<Rule>, String> {
        let Some(rule) = self.index_copy_rule(o)? else {
            return Ok(Vec::new());
        };
        let mut out = vec![rule.clone()];
        let (mul, _, tail) = Self::linear_split(&rule.2.clone().unwrap_or_default());
        for key in keys {
            let (kmul, head, _) = Self::linear_split(key);
            if kmul == mul && !head.is_empty() && !tail.is_empty() {
                let mut steps: Vec<Row> = head
                    .iter()
                    .map(|r| Row {
                        op: r.op.clone(),
                        arg: match r.arg {
                            Arg::C(v) => Arg::C(v & M32 as u64),
                            Arg::K => Arg::K,
                        },
                        w: 32,
                    })
                    .collect();
                steps.extend(tail.clone());
                out.push((rule.0.clone(), rule.1.clone(), Some(steps)));
            }
        }
        Ok(out)
    }

    fn type_shift_value(&self) -> u32 {
        match self.draft.type_size {
            Some(v) => 63 - v.leading_zeros(),
            None => 4,
        }
    }

    fn type_index_candidates(
        &self,
        obs: &[ObsRef],
        first_only: bool,
        key: Option<&[Row]>,
    ) -> Result<Vec<(u64, ObsRef, Vec<Row>, Option<Vec<Row>>)>, String> {
        let keys: Vec<Vec<Row>> = match key {
            Some(k) => vec![k.to_vec()],
            None => {
                if first_only {
                    Vec::new()
                } else {
                    self.table_keys(obs)?
                }
            }
        };
        let shift = self.type_shift_value();
        let scale = |op: &str, arg: u64| -> bool {
            (op == "shl" && arg == shift as u64) || (op == "mul" && arg == (1u64 << shift))
        };
        let mut out = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        let mut seen_cols: Vec<u64> = Vec::new();
        for o in obs {
            let mut cands: Vec<Option<Rule>> = vec![self.column_rule(o)?];
            for k in &keys {
                cands.push(self.keyed_rule(o, k)?);
            }
            if !first_only {
                for r in self.index_copy_rules(o, &keys)? {
                    cands.push(Some(r));
                }
            }
            for rule in cands.into_iter().flatten() {
                if first_only && seen_cols.contains(&o.load.column) {
                    continue;
                }
                let (top, mut steps, key) = rule;
                steps.retain(|r| r.op != "sx");
                let mut ok = true;
                if let Some(last) = steps.last() {
                    if scale(&last.op, last.arg_u64().unwrap_or(u64::MAX)) {
                        steps.pop();
                    } else {
                        let found = x86sym::walk(&o.expr).iter().any(|x| {
                            matches!(x, Expr::Op { name, a, b: Some(b), .. }
                                if **a == top && matches!(&**b, Expr::Const(_))
                                    && scale(name, b.as_const().unwrap()))
                        });
                        if !found {
                            ok = false;
                        }
                    }
                }
                if !ok {
                    continue;
                }
                let sig = format!(
                    "{}|{}|{}",
                    o.load.column,
                    rows_key(&steps),
                    key.as_ref().map(|k| rows_key(k)).unwrap_or_default()
                );
                if first_only {
                    seen_cols.push(o.load.column);
                } else {
                    if seen.contains(&sig) {
                        continue;
                    }
                    seen.push(sig);
                }
                out.push((o.load.column, o.clone(), steps, key));
            }
        }
        if !first_only {
            out.sort_by_key(|(_, _, steps, _)| std::cmp::Reverse(steps.len()));
        }
        Ok(out)
    }

    fn type_columns(&self, obs: &[ObsRef]) -> Result<BTreeMap<u64, (ObsRef, Vec<Row>, Option<Vec<Row>>)>, String> {
        let mut out = BTreeMap::new();
        for (col, o, steps, key) in self.type_index_candidates(obs, true, None)? {
            out.entry(col).or_insert((o, steps, key));
        }
        Ok(out)
    }

    fn count_header(states: &[(u32, State)], stride: u64) -> Option<(u64, Vec<HStep>)> {
        for c in exprs::size_candidates(states) {
            let r = c.ratio;
            if (r - stride as f64).abs() < 0.01 || (r * 8.0 - stride as f64).abs() < 0.01 {
                return Some((c.slot, c.header));
            }
        }
        None
    }

    // ------------------------------------------------------------ strings

    fn disasm_all(&self, fn_rva: u32) -> Result<Vec<crate::disasm::Insn>, String> {
        let funcs = self.md.exe.funcs()?;
        let end = if funcs.of(fn_rva) == Some(fn_rva) {
            funcs.end(fn_rva)
        } else {
            fn_rva
        };
        let n = end.saturating_sub(fn_rva) as usize;
        let code = read_bytes(&self.md.exe, fn_rva, n);
        let mut cache = self.dis_cache.borrow_mut();
        if cache.is_none() {
            *cache = Some(crate::disasm::Disassembler::new()?);
        }
        cache
            .as_mut()
            .unwrap()
            .disasm(code, self.md.exe.base + fn_rva as u64, 0)
    }

    /// 函数体里是否出现 `and r32, 0xFFFFFF`（对应原型的 MASK_24 字节模式）。
    fn has_mask24(&self, fn_rva: u32) -> bool {
        let Ok(funcs) = self.md.exe.funcs() else {
            return false;
        };
        let end = if funcs.of(fn_rva) == Some(fn_rva) {
            funcs.end(fn_rva)
        } else {
            fn_rva
        };
        let n = end.saturating_sub(fn_rva) as usize;
        let code = read_bytes(&self.md.exe, fn_rva, n);
        let mut i = 0usize;
        while i + 6 <= code.len() {
            if code[i] == 0x81
                && (0xE0..=0xE7).contains(&code[i + 1])
                && code[i + 2] == 0xFF
                && code[i + 3] == 0xFF
                && code[i + 4] == 0xFF
                && code[i + 5] == 0x00
            {
                return true;
            }
            i += 1;
        }
        false
    }

    fn mask24_sites(&self, fn_rva: u32) -> Result<Vec<(u32, String, Option<Vec<String>>)>, String> {
        let ins = self.disasm_all(fn_rva)?;
        let base = self.md.exe.base;
        let mut out = Vec::new();
        for i in &ins {
            if i.mnemonic != "and" {
                continue;
            }
            let ops = crate::opstr::parse_operands(&i.mnemonic, &i.op_str);
            if ops.len() != 2 {
                continue;
            }
            if let Some(v) = ops[1].imm() {
                if v == 0xFFFFFF {
                    let reg = ops[0].reg().map(|r| r.name().to_string()).unwrap_or_default();
                    out.push(((i.address - base + i.size as u64) as u32, full_reg(&reg), None));
                }
            }
        }
        Ok(out)
    }

    fn split_mask_sites(&self, fn_rva: u32) -> Result<Vec<(u32, String, Option<Vec<String>>)>, String> {
        let ins = self.disasm_all(fn_rva)?;
        let base = self.md.exe.base;
        let mut out = Vec::new();
        for k in 0..ins.len() {
            if ins[k].mnemonic != "cmovs" || k < 2 || k + 1 >= ins.len() {
                continue;
            }
            let ops = crate::opstr::parse_operands(&ins[k].mnemonic, &ins[k].op_str);
            if ops.len() != 2 {
                continue;
            }
            let (Some(dst_r), Some(src_r)) = (ops[0].reg(), ops[1].reg()) else {
                continue;
            };
            let dst = dst_r.name().to_string();
            let src = src_r.name().to_string();
            let mut imms: HashMap<String, i64> = HashMap::new();
            for item in &ins[k.saturating_sub(4)..k] {
                if item.mnemonic != "mov" {
                    continue;
                }
                let o = crate::opstr::parse_operands(&item.mnemonic, &item.op_str);
                if o.len() != 2 {
                    continue;
                }
                if let (Some(r), Some(v)) = (o[0].reg(), o[1].imm()) {
                    imms.insert(r.name().to_string(), v);
                }
            }
            let Some(nxt) = (k + 1..(k + 5).min(ins.len())).find(|j| {
                if ins[*j].mnemonic != "and" {
                    return false;
                }
                let o = crate::opstr::parse_operands(&ins[*j].mnemonic, &ins[*j].op_str);
                matches!(o.first().and_then(|x| x.reg()), Some(r) if r.name() == dst)
            }) else {
                continue;
            };
            let (Some(&pos), Some(&neg)) = (imms.get(&dst), imms.get(&src)) else {
                continue;
            };
            let pow2 = |m: i64| m > 0 && (m & (m - 1)) == 0;
            if !(pow2(pos) && pow2(neg) && pos != neg) {
                continue;
            }
            let o = crate::opstr::parse_operands(&ins[nxt].mnemonic, &ins[nxt].op_str);
            let reg = o
                .first()
                .and_then(|x| x.reg())
                .map(|r| full_reg(r.name()))
                .unwrap_or_default();
            out.push((
                (ins[nxt].address - base + ins[nxt].size as u64) as u32,
                reg,
                Some(vec![format!("0x{pos:x}"), format!("0x{neg:x}")]),
            ));
        }
        Ok(out)
    }

    fn stream_cipher(&self, m: &mut Machine, start: u32, reg: &str) -> Result<Option<(Vec<Row>, u64, State)>, String> {
        let mut regs: HashMap<String, Expr> = HashMap::new();
        regs.insert(full_reg(reg), x86sym::sym("off"));
        m.trace = true;
        let st = match m.run(start, regs, 160, &HashMap::new(), None) {
            Ok(v) => v,
            Err(e) => {
                m.trace = false;
                return Err(e);
            }
        };
        m.trace = false;
        let off = x86sym::sym("off");
        let mut key: Option<Expr> = None;
        for ev in &st.events {
            if ev.kind != "op" || ev.size != 64 {
                continue;
            }
            if ev.target.as_ref() != Some(&x86sym::sym("xor")) {
                continue;
            }
            let vals: Vec<&Expr> = [ev.value.as_ref(), ev.value2.as_ref()].into_iter().flatten().collect();
            if !vals.iter().any(|v| matches!(v, Expr::Ld { .. })) {
                continue;
            }
            key = vals
                .iter()
                .find(|v| exprs::only_depends_on(v, &off))
                .map(|v| (*v).clone());
            if key.is_some() {
                break;
            }
        }
        let Some(key) = key else { return Ok(None) };
        let mut step = None;
        for ev in &st.events {
            if ev.kind != "op" || ev.size != 64 {
                continue;
            }
            if ev.target.as_ref() != Some(&x86sym::sym("add")) {
                continue;
            }
            if ev.value.as_ref() != Some(&key) {
                continue;
            }
            if let Some(Expr::Const(v)) = ev.value2.as_ref() {
                step = Some(*v);
                break;
            }
        }
        let Some(step) = step else { return Ok(None) };
        let Ok((steps, extra)) = linearize_rows(&key, &|x: &Expr| *x == off) else {
            return Ok(None);
        };
        if !extra.is_empty() {
            return Ok(None);
        }
        let rows: Vec<Row> = steps.into_iter().filter(|r| r.op != "trunc").collect();
        Ok(Some((rows, step, st)))
    }

    fn string_cipher(&mut self, fn_rva: u32, sites: &[(u32, String, Option<Vec<String>>)]) -> Result<bool, String> {
        let mut m = self.machine()?;
        for (at, reg, masks) in sites {
            let got = self.stream_cipher(&mut m, *at, reg)?;
            let Some((key, step, st)) = got else { continue };
            let hs = exprs::header_exprs(&[(fn_rva, st)]);
            if hs.is_empty() {
                continue;
            }
            let mut v: Vec<&(u64, Vec<HStep>)> = hs.iter().collect();
            v.sort_by_key(|(slot, steps)| (*slot, rows_key(&hsteps_to_rows(steps))));
            let (slot, steps) = v[0];
            self.header_entry("strings", *slot, steps);
            self.draft.strings = Some(StringsSpec {
                offset: "strings".into(),
                key: key.clone(),
                step,
                index_masks: masks.clone(),
            });
            self.string_fn = Some(fn_rva);
            self.d.put(
                "strings",
                fn_rva as u64,
                format!("decrypt loop in GetStringFromIndex at {fn_rva:#x}"),
            );
            return Ok(true);
        }
        Ok(false)
    }

    fn strings(&mut self) -> Result<bool, String> {
        self.reload()?;
        // 1) 优先相信带了 0xFFFFFF 掩码的字符串函数
        let mut counts: Vec<(u32, usize)> = Vec::new();
        for o in &self.obs {
            if o.consumer != "call" {
                continue;
            }
            if let Expr::Const(v) = o.target {
                if v <= u32::MAX as u64 {
                    let fn_rva = v as u32;
                    match counts.iter_mut().find(|(f, _)| *f == fn_rva) {
                        Some((_, c)) => *c += 1,
                        None => counts.push((fn_rva, 1)),
                    }
                }
            }
        }
        let mut order: Vec<(u32, usize)> = counts.clone();
        order.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        let dbg = std::env::var_os("SG_DEBUG").is_some();
        // 1) 优先相信带了 0xFFFFFF 掩码的字符串函数
        let mask24_fn = order.iter().map(|(f, _)| *f).find(|f| self.has_mask24(*f));
        if dbg {
            eprintln!("[dbg] call targets: {}", order.len());
            for (f, c) in order.iter().take(6) {
                eprintln!(
                    "      {f:#x}: {c} mask24={} end={:#x}",
                    self.has_mask24(*f),
                    self.md.exe.funcs().map(|x| x.end(*f)).unwrap_or(0)
                );
            }
            eprintln!("[dbg] mask24 fn: {mask24_fn:?}");
        }
        if let Some(fn_rva) = mask24_fn {
            let sites = self.mask24_sites(fn_rva)?;
            if dbg {
                eprintln!("[dbg] mask24 sites: {} {sites:?}", sites.len());
            }
            if self.string_cipher(fn_rva, &sites)? {
                return Ok(true);
            }
        }
        for (cand, _) in order.iter() {
            let sites = self.split_mask_sites(*cand)?;
            if dbg && !sites.is_empty() {
                eprintln!("[dbg] split sites {cand:#x}: {}", sites.len());
            }
            if !sites.is_empty() && self.string_cipher(*cand, &sites)? {
                return Ok(true);
            }
        }
        self.d.fail(
            "strings",
            "no string lookup with a recognised index mask and decrypt loop".into(),
        );
        Ok(false)
    }

    // ------------------------------------------------------------ images

    fn images(&mut self) -> Result<bool, String> {
        let string_fn = self.string_fn;
        let sigs = self.signatures();
        for (sig, obs) in sigs {
            let target = string_fn.map(|f| Expr::Const(f as u64));
            for o in obs.iter() {
                if o.consumer != "call" || o.target != *target.as_ref().unwrap_or(&Expr::Unknown) {
                    continue;
                }
                let Some(rule) = self.column_rule(o)? else { continue };
                let mut cols = BTreeMap::new();
                cols.insert(
                    "name".to_string(),
                    ColumnSpec {
                        at: o.load.column,
                        width: None,
                        steps: spec_rows(&rule.1, 32),
                        key: None,
                        nullable: false,
                    },
                );
                self.put_table("images", &sig, rule.2.clone(), cols, None);
                self.reload()?;
                let mut first = Vec::new();
                let mut ok = true;
                for i in 0..4u32 {
                    match self.md.column("images", "name", i, None) {
                        Ok(Some(v)) => first.push(self.md.string(v as u32).unwrap_or_default()),
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok || !first.iter().all(|n| n.ends_with(".dll")) {
                    continue;
                }
                let Some(count) = Self::count_header(&self.init_states, sig.3) else {
                    self.d.fail(
                        "tables.images",
                        "no size header divided by the image record size".into(),
                    );
                    return Ok(false);
                };
                self.header_entry("images_size", count.0, &count.1);
                if let Some(t) = self.draft.tables.get_mut("images") {
                    t.count = Some("images_size".into());
                }
                self.d.put(
                    "tables.images",
                    sig.1 as u64,
                    format!("startup table whose column {:#x} names assemblies", o.load.column),
                );
                return self.image_ranges(&obs);
            }
        }
        self.drop_tables(&["images"]);
        self.d
            .fail("tables.images", "no table column decodes to assembly names".into());
        Ok(false)
    }

    fn image_ranges(&mut self, obs: &[ObsRef]) -> Result<bool, String> {
        self.reload()?;
        let total = self.md.table_count("images")?;
        let table_key = self.draft.tables.get("images").and_then(|t| t.key.clone());
        let mut cols: Vec<(u64, ObsRef, Vec<Row>, Vec<u64>, Option<Json>)> = Vec::new();
        for (o, rule) in self.rules(obs, None)? {
            if o.load.width != 32 {
                continue;
            }
            let own_key = rule.2.as_ref().map(|k| key_spec(k));
            let rows: Vec<u32> = (0..total).collect();
            let Ok(raw) = self.decoded_rows("images", o.load.column, 32, &rule.1, rule.2.as_ref(), &rows) else {
                continue;
            };
            let key_json = own_key.filter(|k| Some(k) != table_key.as_ref().map(|t| key_spec(t)).as_ref());
            cols.push((o.load.column, o.clone(), rule.1.clone(), raw, key_json));
        }
        let mut cands: Vec<ImgRange> = Vec::new();
        for (sc, _so, ssteps, sraw, skey) in &cols {
            if sraw.is_empty() {
                continue;
            }
            for op in ["xor", "sub"] {
                let mask = sraw[0];
                let starts: Vec<u64> = sraw
                    .iter()
                    .map(|v| {
                        if op == "xor" {
                            v ^ mask
                        } else {
                            v.wrapping_sub(mask) & M32 as u64
                        }
                    })
                    .collect();
                if starts.windows(2).any(|w| w[1] < w[0]) {
                    continue;
                }
                for (cc, _co, csteps, craw, ckey) in &cols {
                    if cc == sc || total < 2 || craw.is_empty() {
                        continue;
                    }
                    for op2 in ["xor", "sub"] {
                        let want = starts[1].wrapping_sub(starts[0]);
                        let m2 = if op2 == "xor" {
                            craw[0] ^ want
                        } else {
                            (craw[0].wrapping_sub(want)) & M32 as u64
                        };
                        let counts: Vec<u64> = craw
                            .iter()
                            .map(|v| {
                                if op2 == "xor" {
                                    v ^ m2
                                } else {
                                    v.wrapping_sub(m2) & M32 as u64
                                }
                            })
                            .collect();
                        let end = starts[starts.len() - 1].wrapping_add(counts[counts.len() - 1]);
                        if end <= total as u64 || counts.iter().any(|c| *c > end) {
                            continue;
                        }
                        let tiles = (0..starts.len() - 1).all(|i| starts[i].wrapping_add(counts[i]) == starts[i + 1]);
                        if !tiles || cands.iter().any(|c| c.end == end) {
                            continue;
                        }
                        let mut ssteps2 = ssteps.clone();
                        ssteps2.push(Row::c(op, mask, 32));
                        let mut csteps2 = csteps.clone();
                        csteps2.push(Row::c(op2, m2, 32));
                        cands.push(ImgRange {
                            end,
                            sc: *sc,
                            cc: *cc,
                            start_spec: chain_spec(*sc, &spec_rows(&ssteps2, 32), 32, false, skey.clone()),
                            count_spec: chain_spec(*cc, &spec_rows(&csteps2, 32), 32, false, ckey.clone()),
                        });
                    }
                }
            }
        }
        if cands.is_empty() {
            self.d
                .fail("tables.images.ranges", "no column pair tiles the type table".into());
            return Ok(false);
        }
        if std::env::var_os("SG_DEBUG").is_some() {
            eprintln!(
                "[dbg] image cands: {:?}",
                cands.iter().map(|c| (c.end, c.sc, c.cc)).collect::<Vec<_>>()
            );
        }
        for c in &cands {
            if !self.image_range_cands.iter().any(|x| x.end == c.end) {
                self.image_range_cands.push(c.clone());
            }
        }
        self.use_image_range(&cands[0]);
        Ok(true)
    }

    fn use_image_range(&mut self, cand: &ImgRange) {
        if let Some(t) = self.draft.tables.get_mut("images") {
            t.columns.insert(
                "type_start".to_string(),
                ColumnSpec {
                    at: cand.sc,
                    width: None,
                    steps: Vec::new(),
                    key: None,
                    nullable: false,
                },
            );
            t.columns.insert(
                "type_count".to_string(),
                ColumnSpec {
                    at: cand.cc,
                    width: None,
                    steps: Vec::new(),
                    key: None,
                    nullable: false,
                },
            );
        }
        // 直接用 chain_spec 产出的 Json 覆盖两列，保证 steps/key 结构一致。
        if let Some(t) = self.draft.tables.get_mut("images") {
            for (name, spec) in [("type_start", &cand.start_spec), ("type_count", &cand.count_spec)] {
                if let Some(c) = spec.as_obj() {
                    let at = c.get("at").and_then(|v| v.as_str()).unwrap_or("0x0");
                    let at = u64::from_str_radix(at.trim_start_matches("0x"), 16).unwrap_or(0);
                    let mut col = ColumnSpec::at(at);
                    col.width = c.get("width").and_then(|v| v.as_i64()).map(|v| v as u32);
                    if let Some(Json::Arr(steps)) = c.get("steps") {
                        col.steps = json_rows(steps);
                    }
                    col.key = c.get("key").cloned();
                    col.nullable = c.get("nullable").and_then(|v| v.as_bool_simple()).unwrap_or(false);
                    t.columns.insert(name.to_string(), col);
                }
            }
        }
        self.d.put(
            "tables.images.ranges",
            cand.sc,
            format!("columns {:#x}/{:#x} tile types 0..{}", cand.sc, cand.cc, cand.end),
        );
    }

    fn settle_image_ranges(&mut self) -> Result<bool, String> {
        self.reload()?;
        let n = self.md.table_count("types")? as u64;
        let mut pick: Option<ImgRange> = None;
        for c in &self.image_range_cands {
            if n >= c.end && n - c.end <= 8 {
                match &pick {
                    Some(p) if n - p.end <= n - c.end => {}
                    _ => {
                        pick = Some(ImgRange {
                            end: c.end,
                            sc: c.sc,
                            cc: c.cc,
                            start_spec: c.start_spec.clone(),
                            count_spec: c.count_spec.clone(),
                        })
                    }
                }
            }
        }
        if pick.is_none() {
            self.image_ranges_by_search(n)?;
            for c in &self.image_range_cands {
                if n >= c.end && n - c.end <= 8 {
                    match &pick {
                        Some(p) if n - p.end <= n - c.end => {}
                        _ => {
                            pick = Some(ImgRange {
                                end: c.end,
                                sc: c.sc,
                                cc: c.cc,
                                start_spec: c.start_spec.clone(),
                                count_spec: c.count_spec.clone(),
                            })
                        }
                    }
                }
            }
        }
        let Some(cand) = pick else {
            self.d.fail(
                "tables.images.ranges",
                format!("no tiling column pair ends at the {n} types"),
            );
            return Ok(false);
        };
        self.use_image_range(&cand);
        if let Some(t) = self.draft.tables.get_mut("types") {
            if let Some(cv) = t.count_value {
                if cv != cand.end {
                    t.count_value = Some(cand.end);
                    self.types_cache = None;
                }
            }
        }
        Ok(true)
    }

    fn image_ranges_by_search(&mut self, n: u64) -> Result<(), String> {
        self.reload()?;
        let total = self.md.table_count("images")?;
        if total < 3 {
            return Ok(());
        }
        let (data, base, size) = self.geom("images")?;
        let mut keys: Vec<u64> = Vec::new();
        for i in 0..total {
            keys.push(self.md.record_key("images", i)?.unwrap_or(0));
        }
        let mut raw: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut c = 0u64;
        while c + 4 <= size {
            let mut v = Vec::new();
            for i in 0..total {
                let pos = base + size as i64 * i as i64 + c as i64;
                v.push(if pos < 0 { 0 } else { le_u64(data, pos as usize, 4) });
            }
            raw.insert(c, v);
            c += 4;
        }
        let mut taken: Vec<u64> = Vec::new();
        if let Some(t) = self.draft.tables.get("images") {
            for col in t.columns.values() {
                taken.push(col.at);
            }
        }
        let forms = forms32();
        let fit = |col: u64, want0: u64| -> Vec<(Vec<u64>, Vec<Row>)> {
            let mut out = Vec::new();
            let vals = raw.get(&col).cloned().unwrap_or_default();
            if vals.is_empty() {
                return out;
            }
            for (o1, a1, o2, a2) in &forms {
                let r = vals[0];
                let k = keys[0];
                let c = if a2 == "c" {
                    solve32_op(o2)(op32(o1)(r, k), want0)
                } else {
                    solve32_op(o1)(r, undo32_op(o2)(want0, k))
                };
                let mapped: Vec<u64> = vals
                    .iter()
                    .zip(keys.iter())
                    .map(|(v, kk)| {
                        op32(o2)(
                            op32(o1)(*v, if a1 == "k" { *kk } else { c }),
                            if a2 == "k" { *kk } else { c },
                        )
                    })
                    .collect();
                let step1 = if a1 == "k" { Row::k(o1, 32) } else { Row::c(o1, c, 32) };
                let step2 = if a2 == "k" { Row::k(o2, 32) } else { Row::c(o2, c, 32) };
                out.push((mapped, vec![step1, step2]));
            }
            out
        };
        for sc in raw.keys().copied().collect::<Vec<u64>>() {
            if taken.contains(&sc) {
                continue;
            }
            for (starts, ssteps) in fit(sc, 0) {
                if starts.windows(2).any(|w| w[1] < w[0]) || starts[starts.len() - 1] > n {
                    continue;
                }
                for cc in raw.keys().copied().collect::<Vec<u64>>() {
                    if cc == sc || taken.contains(&cc) {
                        continue;
                    }
                    for (counts, csteps) in fit(cc, starts[1].wrapping_sub(starts[0])) {
                        let end = starts[starts.len() - 1].wrapping_add(counts[counts.len() - 1]);
                        if n < end || n - end > 8 {
                            continue;
                        }
                        let tiles = (0..starts.len() - 1).all(|i| starts[i].wrapping_add(counts[i]) == starts[i + 1]);
                        if !tiles {
                            continue;
                        }
                        self.image_range_cands.push(ImgRange {
                            end,
                            sc,
                            cc,
                            start_spec: chain_spec(sc, &ssteps, 32, false, None),
                            count_spec: chain_spec(cc, &csteps, 32, false, None),
                        });
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ types

    fn types(&mut self) -> Result<bool, String> {
        let string_fn = self.string_fn;
        let Some(target) = string_fn.map(|f| Expr::Const(f as u64)) else {
            self.d.fail(
                "tables.types",
                "no table with a type-name column and a size header".into(),
            );
            return Ok(false);
        };
        let sigs = self.signatures();
        for (sig, obs) in sigs {
            if sig.0 != "HDR" || sig.3 < 16 {
                continue;
            }
            let named: Vec<ObsRef> = obs
                .iter()
                .filter(|o| o.consumer == "call" && o.target == target && o.load.index.is_some())
                .cloned()
                .collect();
            if named.is_empty() {
                continue;
            }
            let count = Self::count_header(&self.init_states, sig.3);
            let mut sizes: Vec<Sizes> = Vec::new();
            match &count {
                Some(c) => sizes.push(Sizes::Header(c.clone())),
                None => {
                    let mut cands = self.image_range_cands.clone();
                    cands.sort_by_key(|c| std::cmp::Reverse(c.end));
                    for c in cands {
                        sizes.push(Sizes::Count(c.end));
                    }
                }
            }
            if self.types_sized(&sig, &named, &sizes)? {
                return Ok(self.settle_image_ranges()? && self.type_links()?);
            }
            if count.is_none() {
                let bounds = self.name_boundaries(&sig, &named)?;
                if !bounds.is_empty()
                    && self.types_sized(
                        &sig,
                        &named,
                        &bounds.iter().copied().map(Sizes::Count).collect::<Vec<_>>(),
                    )?
                {
                    return Ok(self.settle_image_ranges()? && self.type_links()?);
                }
            }
        }
        self.d.fail(
            "tables.types",
            "no table with a type-name column and a size header".into(),
        );
        Ok(false)
    }

    fn name_boundaries(&mut self, sig: &Sig, named: &[ObsRef]) -> Result<Vec<u64>, String> {
        let mut out: Vec<u64> = Vec::new();
        let rules = self.rules(named, Some(&[]))?;
        for (o, rule) in rules.into_iter().take(6) {
            let mut cols = BTreeMap::new();
            cols.insert(
                "name".to_string(),
                ColumnSpec {
                    at: o.load.column,
                    width: None,
                    steps: spec_rows(&rule.1, 32),
                    key: None,
                    nullable: false,
                },
            );
            self.put_table("types", sig, None, cols, None);
            self.reload()?;
            let (data, base, size) = self.geom("types")?;
            let limit = ((data.len() as i64 - base) / size as i64).max(0) as u64;
            if let Some(t) = self.draft.tables.get_mut("types") {
                t.count_value = Some(limit);
            }
            let ok = |i: u64| -> bool {
                match self.md.column("types", "name", i as u32, None) {
                    Ok(Some(v)) => self.md.string(v as u32).map(|s| is_ident(&s)).unwrap_or(false),
                    _ => false,
                }
            };
            let block = |b: u64| -> bool {
                let mut c = 0;
                for i in b..b + 64 {
                    if ok(i) {
                        c += 1;
                    }
                }
                c >= 56
            };
            if limit < 64 || !block(0) {
                continue;
            }
            let mut lo = 0u64;
            let mut hi = limit - 64;
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                if block(mid) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let mut end = lo + 64;
            while end < limit && ok(end) {
                end += 1;
            }
            if !out.contains(&end) {
                out.push(end);
            }
        }
        self.drop_tables(&["types"]);
        Ok(out)
    }

    fn types_sized(&mut self, sig: &Sig, named: &[ObsRef], sizes: &[Sizes]) -> Result<bool, String> {
        for size in sizes {
            match size {
                Sizes::Header((slot, steps)) => {
                    self.put_table("types", sig, None, BTreeMap::new(), Some("types_size"));
                    self.header_entry("types_size", *slot, steps);
                }
                Sizes::Count(v) => {
                    self.put_table("types", sig, None, BTreeMap::new(), None);
                    if let Some(t) = self.draft.tables.get_mut("types") {
                        t.count_value = Some(*v);
                    }
                }
            }
            self.types_cache = None;
            self.reload()?;
            let n = self.md.table_count("types")?;
            let mut rows: Vec<u32> = Vec::new();
            let step = (n / 4000).max(1);
            let mut i = 0;
            while i < n {
                rows.push(i);
                i += step;
            }
            for i in n.saturating_sub(64)..n {
                if !rows.contains(&i) {
                    rows.push(i);
                }
            }
            let mut texts: BTreeMap<u64, (Vec<Row>, Vec<String>)> = BTreeMap::new();
            let mut score: BTreeMap<u64, (f64, f64, f64)> = BTreeMap::new();
            for (o, rule) in self.rules(named, Some(&[]))? {
                let Ok(vals) = self.decoded_rows("types", o.load.column, 32, &rule.1, None, &rows) else {
                    continue;
                };
                let t: Vec<String> = vals
                    .iter()
                    .map(|v| self.md.string(*v as u32).unwrap_or_default())
                    .collect();
                if t.is_empty() {
                    continue;
                }
                let named_t: Vec<&String> = t.iter().filter(|x| !x.is_empty()).collect();
                let id = named_t.iter().filter(|x| is_ident(x)).count() as f64 / named_t.len().max(1) as f64;
                let uniq = {
                    let s: HashSet<&String> = t.iter().collect();
                    s.len() as f64
                } / t.len() as f64;
                let empty = t.iter().filter(|x| x.is_empty()).count() as f64 / t.len() as f64;
                let c = o.load.column;
                let better = match score.get(&c) {
                    Some(old) => id > old.0 || (id == old.0 && uniq > old.1),
                    None => true,
                };
                if better {
                    texts.insert(c, (rule.1.clone(), t));
                    score.insert(c, (id, uniq, empty));
                }
            }
            let names: Vec<u64> = score
                .iter()
                .filter(|(_, (ok, uniq, empty))| *ok > 0.99 && *uniq > 0.5 && *empty < 0.1)
                .map(|(c, _)| *c)
                .collect();
            let spaces: Vec<u64> = score
                .iter()
                .filter(|(_, (_, _, empty))| *empty > 0.3)
                .filter(|(c, _)| {
                    texts
                        .get(c)
                        .map(|(_, t)| t.iter().any(|x| x == "System"))
                        .unwrap_or(false)
                })
                .map(|(c, _)| *c)
                .collect();
            if names.is_empty() {
                self.drop_tables(&["types", "types_size"]);
                continue;
            }
            let name_col = names[0];
            let mut cols = BTreeMap::new();
            cols.insert(
                "name".to_string(),
                ColumnSpec {
                    at: name_col,
                    width: None,
                    steps: spec_rows(&texts[&name_col].0, 32),
                    key: None,
                    nullable: false,
                },
            );
            if let Some(&sp) = spaces.first() {
                cols.insert(
                    "namespace".to_string(),
                    ColumnSpec {
                        at: sp,
                        width: None,
                        steps: spec_rows(&texts[&sp].0, 32),
                        key: None,
                        nullable: false,
                    },
                );
            }
            let sig2 = sig.clone();
            // 原型是就地改 columns，保留先前的 count / count_value
            if let Some(t) = self.draft.tables.get_mut("types") {
                t.columns = cols;
            } else {
                self.put_table("types", &sig2, None, cols, None);
            }
            if let Some(t) = self.draft.tables.get_mut("types") {
                if matches!(size, Sizes::Count(_)) && t.count_value.is_none() {
                    if let Sizes::Count(v) = size {
                        t.count_value = Some(*v);
                    }
                }
            }
            self.types_sig = Some(sig.clone());
            self.types_obs = self
                .signatures()
                .into_iter()
                .find(|(s, _)| *s == *sig)
                .map(|(_, v)| v)
                .unwrap_or_default();
            self.d.put(
                "tables.types",
                sig.1 as u64,
                format!("table whose column {name_col:#x} decodes to type names"),
            );
            return Ok(true);
        }
        Ok(false)
    }

    fn type_array(&mut self) -> Result<(Vec<u8>, u64), String> {
        let size = self.md.type_size();
        let at = TYPE_LAYOUTS
            .iter()
            .find(|(s, _)| *s == size)
            .map(|(_, a)| *a)
            .unwrap_or(10);
        let mut base_rva = self.md.types_base()?;
        let mut blob: Vec<u8> = Vec::new();
        let chunk = 1usize << 16;
        let limit = 1usize << 22;
        while (blob.len() as u64) / size < limit as u64 {
            let part = read_bytes(&self.md.exe, base_rva, size as usize * chunk).to_vec();
            let mut cut = None;
            for i in 0..part.len() / size as usize {
                let k = part[size as usize * i + at as usize];
                if !(TYPE_KIND_MIN..=TYPE_KIND_MAX).contains(&k) {
                    cut = Some(size as usize * i);
                    break;
                }
            }
            if let Some(c) = cut {
                blob.extend_from_slice(&part[..c]);
                break;
            }
            if part.len() < size as usize * chunk {
                let keep = part.len() / size as usize * size as usize;
                blob.extend_from_slice(&part[..keep]);
                break;
            }
            blob.extend_from_slice(&part);
            base_rva = base_rva.wrapping_add(part.len() as u32);
        }
        let count = blob.len() as u64 / size;
        Ok((blob, count))
    }

    fn type_data(&mut self, index: u64) -> Result<Option<u64>, String> {
        if self.type_array_cache.is_none() {
            let (blob, count) = self.type_array()?;
            self.type_array_cache = Some((blob, count));
        }
        let (blob, count) = self.type_array_cache.as_ref().unwrap();
        let size = self.md.type_size();
        if index >= *count || (blob.len() as u64) < size * (index + 1) {
            return Ok(None);
        }
        let n = if size == 16 { 8 } else { 4 };
        Ok(Some(le_u64(blob, (size * index) as usize, n)))
    }

    fn type_links(&mut self) -> Result<bool, String> {
        self.reload()?;
        let lt = self.light_types()?;
        let get = |ns: &str, name: &str| lt.iter().find(|t| t.namespace == ns && t.name == name).map(|t| t.index);
        let boolean = get("System", "Boolean");
        let valuetype = get("System", "ValueType");
        let n = self.md.table_count("types")?;
        let mut have_parent = self
            .draft
            .tables
            .get("types")
            .map(|t| t.columns.contains_key("parent"))
            .unwrap_or(false);
        let mut have_decl = self
            .draft
            .tables
            .get("types")
            .map(|t| t.columns.contains_key("declaring"))
            .unwrap_or(false);
        let obs = self.types_obs.clone();
        for (c, (_o, steps, key)) in self.type_columns(&obs)? {
            if key.is_some() {
                continue;
            }
            let mut vals = Vec::with_capacity(n as usize);
            for i in 0..n {
                vals.push(self.decoded_at("types", c, 32, &steps, None, i)?);
            }
            if vals.is_empty() {
                continue;
            }
            let none = vals.iter().filter(|v| **v == M32 as u64).count() as f64 / n as f64;
            let b = boolean.map(|i| vals.get(i as usize).copied().unwrap_or(M32 as u64));
            if let (Some(b), Some(vt)) = (b, valuetype) {
                if b != M32 as u64 && self.type_data(b)? == Some(vt as u64) && !have_parent {
                    if let Some(t) = self.draft.tables.get_mut("types") {
                        t.columns.insert(
                            "parent".to_string(),
                            ColumnSpec {
                                at: c,
                                width: None,
                                steps: spec_rows(&steps, 32),
                                key: None,
                                nullable: true,
                            },
                        );
                    }
                    self.d.put(
                        "tables.types.parent",
                        c,
                        "Boolean's value resolves to System.ValueType".into(),
                    );
                    have_parent = true;
                    continue;
                }
            }
            if none > 0.5 && !have_decl {
                if let Some(t) = self.draft.tables.get_mut("types") {
                    t.columns.insert(
                        "declaring".to_string(),
                        ColumnSpec {
                            at: c,
                            width: None,
                            steps: spec_rows(&steps, 32),
                            key: None,
                            nullable: true,
                        },
                    );
                }
                self.d.put(
                    "tables.types.declaring",
                    c,
                    format!("{:.0}% of types have none", none * 100.0),
                );
                have_decl = true;
            }
        }
        if !have_parent {
            have_parent = self.parent_by_anchors(&lt)?;
        }
        if !have_decl {
            have_decl = self.declaring_by_anchors(&lt)?;
        }
        if !have_parent || !have_decl {
            self.d
                .fail("tables.types.links", "parent/declaring columns not identified".into());
            return Ok(false);
        }
        Ok(true)
    }
}

impl Builder {
    fn anchor_index(lt: &[LightType], ns: &str, name: &str) -> Option<u32> {
        lt.iter().find(|t| t.namespace == ns && t.name == name).map(|t| t.index)
    }

    /// `parent` 列：用 Boolean/Int32/Double/Char → ValueType、
    /// String/Exception → Object 这组锚点反解一列。
    fn parent_by_anchors(&mut self, lt: &[LightType]) -> Result<bool, String> {
        let system = |n: &str| Builder::anchor_index(lt, "System", n);
        let Some(valuetype) = system("ValueType") else {
            return Ok(false);
        };
        let Some(obj) = system("Object") else {
            return Ok(false);
        };
        let mut to_vt = Vec::new();
        for n in ["Boolean", "Int32", "Double", "Char"] {
            let Some(v) = system(n) else { return Ok(false) };
            to_vt.push(v);
        }
        let mut to_obj = Vec::new();
        for n in ["String", "Exception"] {
            let Some(v) = system(n) else { return Ok(false) };
            to_obj.push(v);
        }
        let n = self.md.table_count("types")?;
        self.type_array()?;
        let (count, _) = {
            let (_, c) = self.type_array_cache.as_ref().unwrap();
            (*c, 0)
        };
        let mut entries = Vec::new();
        for j in 0..count {
            if self.type_data(j)? == Some(valuetype as u64) {
                entries.push(j);
            }
        }
        let (_, _, tsize) = self.geom("types")?;
        let taken: Vec<u64> = self
            .draft
            .tables
            .get("types")
            .map(|t| t.columns.values().map(|c| c.at).collect())
            .unwrap_or_default();
        let mut cat = 0u64;
        while cat + 4 <= tsize {
            if taken.contains(&cat) {
                cat += 2;
                continue;
            }
            let mut raw = Vec::with_capacity(n as usize);
            for i in 0..n {
                raw.push(self.raw_u_at("types", cat, 32, i));
            }
            for op in ["add", "xor"] {
                for j in &entries {
                    let base = raw[to_vt[0] as usize];
                    let k = if op == "add" {
                        j.wrapping_sub(base) & M32 as u64
                    } else {
                        j ^ base
                    };
                    let dec = |v: u64| -> u64 {
                        if op == "add" {
                            v.wrapping_add(k) & M32 as u64
                        } else {
                            v ^ k
                        }
                    };
                    let mut ok = true;
                    for i in &to_vt {
                        if self.type_data(dec(raw[*i as usize]))? != Some(valuetype as u64) {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        for i in &to_obj {
                            if self.type_data(dec(raw[*i as usize]))? != Some(obj as u64) {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if !ok {
                        continue;
                    }
                    if let Some(t) = self.draft.tables.get_mut("types") {
                        t.columns.insert(
                            "parent".to_string(),
                            ColumnSpec {
                                at: cat,
                                width: None,
                                steps: spec_rows(&[Row::c(op, k, 32)], 32),
                                key: None,
                                nullable: true,
                            },
                        );
                    }
                    self.d.put(
                        "tables.types.parent",
                        cat,
                        "Boolean, Int32, Double, Char resolve to ValueType, String and Exception to Object".into(),
                    );
                    return Ok(true);
                }
            }
            cat += 2;
        }
        Ok(false)
    }

    /// `declaring` 列：用 SpecialFolder → Environment、KeyCollection → 字典
    /// 以及顶层类型为空这组锚点反解一列。
    fn declaring_by_anchors(&mut self, lt: &[LightType]) -> Result<bool, String> {
        let named = |name: &str| -> Vec<u32> { lt.iter().filter(|t| t.name == name).map(|t| t.index).collect() };
        let folder = named("SpecialFolder");
        let environment = Builder::anchor_index(lt, "System", "Environment");
        let collections_ = named("KeyCollection");
        let (Some(environment), false, false) = (environment, folder.is_empty(), collections_.is_empty()) else {
            return Ok(false);
        };
        let mut top_level = Vec::new();
        for n in ["Boolean", "String", "Object"] {
            let Some(v) = Builder::anchor_index(lt, "System", n) else {
                return Ok(false);
            };
            top_level.push(v);
        }
        let n = self.md.table_count("types")?;
        self.type_array()?;
        let (_, _, tsize) = self.geom("types")?;
        let taken: Vec<u64> = self
            .draft
            .tables
            .get("types")
            .map(|t| t.columns.values().map(|c| c.at).collect())
            .unwrap_or_default();
        let mut cat = 0u64;
        while cat + 4 <= tsize {
            if taken.contains(&cat) {
                cat += 2;
                continue;
            }
            let mut raw = Vec::with_capacity(n as usize);
            for i in 0..n {
                raw.push(self.raw_u_at("types", cat, 32, i));
            }
            let mut freq: HashMap<u64, usize> = HashMap::new();
            for v in &raw {
                *freq.entry(*v).or_insert(0) += 1;
            }
            let Some((mode, hits)) = freq.iter().max_by_key(|(_, v)| **v) else {
                cat += 2;
                continue;
            };
            let (mode, hits) = (*mode, *hits);
            if (hits as f64) / (n as f64) <= 0.5 {
                cat += 2;
                continue;
            }
            for op in ["add", "xor"] {
                let k = if op == "add" {
                    (M32 as u64).wrapping_sub(mode) & M32 as u64
                } else {
                    (M32 as u64) ^ mode
                };
                let dec = |v: u64| -> u64 {
                    if op == "add" {
                        v.wrapping_add(k) & M32 as u64
                    } else {
                        v ^ k
                    }
                };
                if self.type_data(dec(raw[folder[0] as usize]))? != Some(environment as u64) {
                    continue;
                }
                let mut ok = true;
                for i in &top_level {
                    if dec(raw[*i as usize]) != M32 as u64 {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    continue;
                }
                let mut owners = Vec::new();
                for i in &collections_ {
                    let o = self.type_data(dec(raw[*i as usize]))?;
                    match o {
                        Some(v) if v < n as u64 => owners.push(v),
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    continue;
                }
                if let Some(t) = self.draft.tables.get_mut("types") {
                    t.columns.insert(
                        "declaring".to_string(),
                        ColumnSpec {
                            at: cat,
                            width: None,
                            steps: spec_rows(&[Row::c(op, k, 32)], 32),
                            key: None,
                            nullable: true,
                        },
                    );
                }
                self.d.put(
                    "tables.types.declaring",
                    cat,
                    format!(
                        "{:.0}% of types have none; SpecialFolder resolves to Environment and KeyCollection to dictionaries",
                        100.0 * hits as f64 / n as f64
                    ),
                );
                return Ok(true);
            }
            cat += 2;
        }
        Ok(false)
    }
}

/// 表达式级替换（对应原型的 `substitute(expr, {expr: expr})`）。
///
/// `exprs::substitute` 只能代入常量，而原型在这两处代入的是表达式本身。
fn subst_expr(e: &Expr, env: &[(Expr, Expr)]) -> Expr {
    for (k, v) in env {
        if *k == *e {
            return v.clone();
        }
    }
    match e {
        Expr::Unknown | Expr::Const(_) | Expr::Sym(_) => e.clone(),
        Expr::Op { name, a, b, w } => Expr::Op {
            name: name.clone(),
            a: Box::new(subst_expr(a, env)),
            b: b.as_ref().map(|x| Box::new(subst_expr(x, env))),
            w: *w,
        },
        Expr::Ld { size, addr } => Expr::Ld {
            size: *size,
            addr: Box::new(subst_expr(addr, env)),
        },
        Expr::Tr { e: x, w } => Expr::Tr {
            e: Box::new(subst_expr(x, env)),
            w: *w,
        },
        Expr::Sx { e: x, frm } => Expr::Sx {
            e: Box::new(subst_expr(x, env)),
            frm: *frm,
        },
    }
}

fn hsteps_to_rows(steps: &[HStep]) -> Vec<Row> {
    steps
        .iter()
        .map(|s| Row {
            op: s.op.clone(),
            arg: match s.arg {
                HArg::Const(v) => Arg::C(v),
                HArg::Key => Arg::K,
            },
            w: s.w as u32,
        })
        .collect()
}

fn json_rows(steps: &[Json]) -> Vec<Row> {
    steps
        .iter()
        .filter_map(|s| {
            let arr = s.as_arr()?;
            let op = arr.first()?.as_str()?.to_string();
            let arg = match arr.get(1)? {
                Json::Str(x) if x == "k" => Arg::K,
                other => Arg::C(chain::parse_int(other).ok()?),
            };
            let w = arr.get(2).and_then(|v| v.as_i64()).unwrap_or(32) as u32;
            Some(Row { op, arg, w })
        })
        .collect()
}

enum Sizes {
    Header((u64, Vec<HStep>)),
    Count(u64),
}

fn op32(name: &str) -> fn(u64, u64) -> u64 {
    match name {
        "add" => |a, b| a.wrapping_add(b) & M32 as u64,
        "sub" => |a, b| a.wrapping_sub(b) & M32 as u64,
        _ => |a, b| (a ^ b) & M32 as u64,
    }
}

fn solve32_op(name: &str) -> fn(u64, u64) -> u64 {
    match name {
        "add" => |a, b| b.wrapping_sub(a) & M32 as u64,
        "sub" => |a, b| a.wrapping_sub(b) & M32 as u64,
        _ => |a, b| (a ^ b) & M32 as u64,
    }
}

fn undo32_op(name: &str) -> fn(u64, u64) -> u64 {
    match name {
        "add" => |a, b| a.wrapping_sub(b) & M32 as u64,
        "sub" => |a, b| a.wrapping_add(b) & M32 as u64,
        _ => |a, b| (a ^ b) & M32 as u64,
    }
}

fn forms32() -> Vec<(String, String, String, String)> {
    let ops = ["xor", "add", "sub"];
    let args = [("k", "c"), ("c", "k")];
    let mut out = Vec::new();
    for o1 in ops {
        for o2 in ops {
            for (a1, a2) in args {
                out.push((o1.to_string(), a1.to_string(), o2.to_string(), a2.to_string()));
            }
        }
    }
    out
}

// ---------------------------------------------------------------- members

impl Builder {
    fn decoded_rows(
        &self,
        table: &str,
        column: u64,
        width: u32,
        steps: &[Row],
        key: Option<&Vec<Row>>,
        rows: &[u32],
    ) -> Result<Vec<u64>, String> {
        let mut out = Vec::with_capacity(rows.len());
        for i in rows {
            out.push(self.decoded_at(table, column, width, steps, key.map(|k| k.as_slice()), *i)?);
        }
        Ok(out)
    }

    fn count_columns(&mut self) -> Result<Vec<(u64, u32, Vec<Row>, Vec<u64>)>, String> {
        self.reload()?;
        let n = self.md.table_count("types")?;
        let mut found: Vec<((u64, u32), Vec<Row>)> = Vec::new();
        let mut list: Vec<ObsRef> = self
            .obs
            .iter()
            .filter(|o| o.load.base.starts_with("PTR"))
            .cloned()
            .collect();
        list.extend(self.types_obs.iter().cloned());
        for o in list {
            if !matches!(o.load.width, 8 | 16 | 32) {
                continue;
            }
            if o.load.base.starts_with("PTR") && o.load.index.is_some() {
                continue;
            }
            let Some(top) = exprs::decode_chain(&o.expr, &o.load.load, None) else {
                continue;
            };
            let Ok((steps, keys)) = linearize_rows(&top, &|x: &Expr| *x == o.load.load) else {
                continue;
            };
            if !keys.is_empty() {
                continue;
            }
            let steps: Vec<Row> = steps
                .into_iter()
                .filter(|r| r.op != "sx" && r.op != "shl" && r.op != "mul")
                .collect();
            let key = (o.load.column, o.load.width);
            if !found.iter().any(|(k, _)| *k == key) {
                found.push((key, steps));
            }
        }
        let mut out = Vec::new();
        for ((col, width), steps) in found {
            let mut vals = Vec::with_capacity(n as usize);
            for i in 0..n {
                vals.push(self.decoded_at("types", col, width, &steps, None, i)? & M32 as u64);
            }
            out.push((col, width, steps, vals));
        }
        Ok(out)
    }

    fn start_column(&self, obs: &[ObsRef]) -> Option<(u64, u32, Vec<Row>)> {
        for o in obs {
            let Some(index) = o.load.index.as_ref() else {
                continue;
            };
            let leaves = exprs::leaves_of(index);
            let tds: Vec<Expr> = leaves
                .iter()
                .filter(|x| matches!(x, Expr::Ld { .. }) && exprs::pointer_row(x).is_some())
                .cloned()
                .collect();
            if tds.len() != 1 {
                continue;
            }
            let td = tds[0].clone();
            let mut env: HashMap<Expr, u64> = HashMap::new();
            for x in &leaves {
                if *x != td {
                    env.insert(x.clone(), 0);
                }
            }
            let idx = exprs::substitute(index, &env);
            let Ok((steps, keys)) = linearize_rows(&idx, &|x: &Expr| *x == td) else {
                continue;
            };
            if !keys.is_empty() {
                continue;
            }
            let t = exprs::pointer_row(&td)?;
            let width = match &td {
                Expr::Ld { size, .. } => *size as u32 * 8,
                _ => 32,
            };
            let steps = steps.into_iter().filter(|r| r.op != "sx").collect();
            return Some((t.column, width, steps));
        }
        None
    }

    fn solve_count_column(
        &self,
        n: u32,
        starts: &[u64],
        scol: u64,
    ) -> Result<Option<(f64, u64, u32, Vec<Row>)>, String> {
        let mut ties: HashMap<u64, usize> = HashMap::new();
        for s in starts {
            *ties.entry(*s).or_insert(0) += 1;
        }
        let mut order: Vec<u32> = (0..n).collect();
        order.sort_by_key(|i| starts[*i as usize]);
        let mut samples: Vec<(u32, u64)> = Vec::new();
        for w in order.windows(2) {
            let a = w[0];
            let b = w[1];
            let d = starts[b as usize].wrapping_sub(starts[a as usize]);
            if ties.get(&starts[a as usize]).copied().unwrap_or(0) == 1 && d > 0 && d < 0x100 {
                samples.push((a, d));
            }
        }
        if samples.len() < 50 {
            return Ok(None);
        }
        let (_, _, size) = self.geom("types")?;
        let mut best: Option<(f64, u64, u32, Vec<Row>)> = None;
        for width in [8u32, 16u32] {
            let mask = if width >= 64 { M64 } else { (1u64 << width) - 1 };
            let step = (width / 8) as u64;
            if size < step {
                continue;
            }
            let mut col = 0u64;
            while col + step <= size {
                if scol <= col && col < scol + 4 {
                    col += 1;
                    continue;
                }
                let mut raw = Vec::with_capacity(samples.len());
                for (i, _) in &samples {
                    raw.push(self.raw_u_at("types", col, width, *i));
                }
                for op in ["xor", "add"] {
                    let mut votes: HashMap<u64, usize> = HashMap::new();
                    for (r, (_, w)) in raw.iter().zip(samples.iter()).take(300) {
                        let c = if op == "xor" { r ^ w } else { w.wrapping_sub(*r) & mask };
                        *votes.entry(c).or_insert(0) += 1;
                    }
                    let Some((c, _)) = votes.iter().max_by_key(|(_, v)| **v) else {
                        col += 1;
                        continue;
                    };
                    let mut good = 0;
                    for (r, (_, w)) in raw.iter().zip(samples.iter()) {
                        let v = if op == "xor" {
                            (r ^ c) & mask
                        } else {
                            (r.wrapping_add(*c)) & mask
                        };
                        if v == *w {
                            good += 1;
                        }
                    }
                    let score = good as f64 / samples.len() as f64;
                    if score > 0.95 && best.as_ref().map(|b| score > b.0).unwrap_or(true) {
                        best = Some((score, col, width, vec![Row::c(op, *c, width)]));
                    }
                }
                col += 1;
            }
        }
        Ok(best)
    }

    fn type_index_of(&mut self, ns: &str, name: &str) -> Option<u32> {
        self.known(ns, name).ok().flatten()
    }

    fn names_of(
        &mut self,
        trial: &str,
        index: &HashMap<(String, String), u32>,
        sstep: &(u64, u32, Vec<Row>),
        cstep: &(f64, u64, u32, Vec<Row>),
        type_key: (&str, &str),
    ) -> Result<Vec<String>, String> {
        let Some(i) = index.get(&(type_key.0.to_string(), type_key.1.to_string())).copied() else {
            return Ok(Vec::new());
        };
        let st = {
            let raw = self.raw_u("types", sstep.0, sstep.1, i)?;
            let steps = compile_rows(&sstep.2)?;
            chain::apply(&steps, raw, None, sstep.1) & M32 as u64
        };
        let ct = {
            let raw = self.raw_u("types", cstep.1, cstep.2, i)?;
            let steps = compile_rows(&cstep.3)?;
            chain::apply(&steps, raw, None, cstep.2)
        };
        let mut out = Vec::new();
        for j in 0..ct {
            let idx = st.wrapping_add(j) as u32;
            match self.md.column(trial, "name", idx, None)? {
                Some(v) => out.push(self.md.string(v as u32).unwrap_or_default()),
                None => out.push(String::new()),
            }
        }
        Ok(out)
    }

    fn member_role(
        &mut self,
        sig: &Sig,
        key: Option<Vec<Row>>,
        name_col: u64,
        nsteps: &[Row],
        start: &(u64, u32, Vec<Row>),
        best: &(f64, u64, u32, Vec<Row>),
    ) -> Result<Option<String>, String> {
        let trial = format!("_trial_{:x}", sig.1);
        let mut cols = BTreeMap::new();
        cols.insert(
            "name".to_string(),
            ColumnSpec {
                at: name_col,
                width: None,
                steps: spec_rows(nsteps, 32),
                key: None,
                nullable: false,
            },
        );
        self.put_table(&trial, sig, key.clone(), cols, None);
        self.reload()?;
        let mut index: HashMap<(String, String), u32> = HashMap::new();
        for t in self.light_types()? {
            index.insert((t.namespace, t.name), t.index);
        }
        let bnames = self.names_of(&trial, &index, start, best, ("System", "Boolean"))?;
        let mut role: Option<(String, String)> = None;
        if bnames.last().map(|s| s.as_str()) == Some("m_value") {
            role = Some(("fields".into(), "field".into()));
        } else {
            let onames = self.names_of(&trial, &index, start, best, ("System", "Object"))?;
            if onames.iter().any(|n| n == ".ctor") {
                role = Some(("methods".into(), "method".into()));
            } else {
                let snames = self.names_of(&trial, &index, start, best, ("System", "String"))?;
                if snames.iter().any(|n| n == "Chars") {
                    role = Some(("properties".into(), "property".into()));
                }
            }
        }
        let spec = self.draft.tables.remove(&trial);
        let header = self.draft.header.remove(&trial);
        let Some((role, kind)) = role else { return Ok(None) };
        let Some(mut spec) = spec else { return Ok(None) };
        spec.offset = role.clone();
        if let Some(h) = header {
            self.draft.header.insert(role.clone(), h);
        }
        self.draft.tables.insert(role.clone(), spec);
        if let Some(t) = self.draft.tables.get_mut("types") {
            t.columns.insert(
                format!("{kind}_start"),
                ColumnSpec {
                    at: start.0,
                    width: if start.1 != 32 { Some(start.1) } else { None },
                    steps: spec_rows(&start.2, start.1),
                    key: None,
                    nullable: false,
                },
            );
            t.columns.insert(
                format!("{kind}_count"),
                ColumnSpec {
                    at: best.1,
                    width: if best.2 != 32 { Some(best.2) } else { None },
                    steps: spec_rows(&best.3, best.2),
                    key: None,
                    nullable: false,
                },
            );
        }
        self.d.put(
            &format!("tables.{role}"),
            sig.1 as u64,
            format!(
                "{kind} names check out on a known type; ranges tile {:.1}%",
                best.0 * 100.0
            ),
        );
        Ok(Some(role))
    }

    fn members(&mut self) -> Result<bool, String> {
        self.reload()?;
        let n = self.md.table_count("types")?;
        let counts = self.count_columns()?;
        let mut roles: BTreeMap<String, (Sig, Vec<ObsRef>)> = BTreeMap::new();
        let types_sig = self.types_sig.clone();
        let Some(string_fn) = self.string_fn else {
            self.d
                .fail("tables.members", "not identified: [fields, methods, properties]".into());
            return Ok(false);
        };
        let target = Expr::Const(string_fn as u64);
        let sigs = self.signatures();
        for (sig, obs) in sigs {
            if sig.0 != "HDR" || Some(sig.clone()) == types_sig {
                continue;
            }
            let named: Vec<ObsRef> = obs
                .iter()
                .filter(|o| o.consumer == "call" && o.target == target)
                .cloned()
                .collect();
            if named.is_empty() {
                continue;
            }
            let Some(start) = self.start_column(&obs) else {
                continue;
            };
            let mut starts = Vec::with_capacity(n as usize);
            for i in 0..n {
                starts.push(self.decoded_at("types", start.0, start.1, &start.2, None, i)? & M32 as u64);
            }
            let mut best: Option<(f64, u64, u32, Vec<Row>)> = None;
            for (ccol, cwidth, csteps, cvals) in &counts {
                if *ccol == start.0 {
                    continue;
                }
                let mut pairs: Vec<(u64, u64)> = (0..n as usize)
                    .filter(|i| cvals[*i] > 0 && cvals[*i] < 0x10000)
                    .map(|i| (starts[i], cvals[i]))
                    .collect();
                pairs.sort();
                if pairs.len() < (n as usize) / 20 {
                    continue;
                }
                let mut good = 0usize;
                for w in pairs.windows(2) {
                    if w[0].0.wrapping_add(w[0].1) == w[1].0 {
                        good += 1;
                    }
                }
                let score = good as f64 / (pairs.len() - 1).max(1) as f64;
                if score > 0.98 && best.as_ref().map(|b| score > b.0).unwrap_or(true) {
                    best = Some((score, *ccol, *cwidth, csteps.clone()));
                }
            }
            if best.is_none() {
                best = self.solve_count_column(n, &starts, start.0)?;
            }
            let Some(best) = best else { continue };
            for (o, rule) in self.rules(&named, None)? {
                if let Some(role) = self.member_role(&sig, rule.2.clone(), o.load.column, &rule.1, &start, &best)? {
                    roles.insert(role, (sig.clone(), obs.clone()));
                    break;
                }
            }
        }
        if !roles.contains_key("fields") {
            self.fields_by_anchor(&mut roles)?;
        }
        if !roles.contains_key("methods") {
            self.methods_by_anchor(&mut roles)?;
        }
        self.member_obs = roles.clone();
        let missing: Vec<&str> = ["fields", "methods", "properties"]
            .iter()
            .copied()
            .filter(|k| !roles.contains_key(*k))
            .collect();
        if !missing.is_empty() {
            let names: Vec<&str> = missing.clone();
            self.d.fail("tables.members", format!("not identified: {names:?}"));
            if roles.contains_key("fields") && roles.contains_key("methods") {
                let _ = self.member_types()?;
            }
            return Ok(false);
        }
        Ok(self.member_types()? && self.property_accessors()?)
    }

    fn fields_by_anchor(&mut self, roles: &mut BTreeMap<String, (Sig, Vec<ObsRef>)>) -> Result<(), String> {
        self.reload()?;
        let Some(boolean) = self.type_index_of("System", "Boolean") else {
            return Ok(());
        };
        let n = self.md.table_count("types")?;
        let taken: Vec<i64> = roles.values().map(|(s, _)| s.1).collect();
        let types_sig = self.types_sig.clone();
        let Some(string_fn) = self.string_fn else { return Ok(()) };
        let target = Expr::Const(string_fn as u64);
        for (sig, obs) in self.signatures() {
            if sig.0 != "HDR" || sig.3 != 8 || taken.contains(&sig.1) || Some(sig.clone()) == types_sig {
                continue;
            }
            let named: Vec<ObsRef> = obs
                .iter()
                .filter(|o| o.consumer == "call" && o.target == target)
                .cloned()
                .collect();
            if named.is_empty() {
                continue;
            }
            let rules = self.rules(&named, None)?;
            for (o, rule) in rules.into_iter().take(8) {
                let trial = format!("_ftrial_{:x}", sig.1);
                let mut cols = BTreeMap::new();
                cols.insert(
                    "name".to_string(),
                    ColumnSpec {
                        at: o.load.column,
                        width: None,
                        steps: spec_rows(&rule.1, 32),
                        key: None,
                        nullable: false,
                    },
                );
                self.put_table(&trial, &sig, rule.2.clone(), cols, None);
                let row = self.boolean_fields_row(&trial)?;
                self.draft.tables.remove(&trial);
                self.draft.header.remove(&trial);
                let Some(row) = row else { continue };
                for start in self.start_columns(n, boolean, row)? {
                    let mut starts = Vec::with_capacity(n as usize);
                    for i in 0..n {
                        starts.push(self.decoded_at("types", start.0, start.1, &start.2, None, i)? & M32 as u64);
                    }
                    let Some(best) = self.solve_count_column(n, &starts, start.0)? else {
                        continue;
                    };
                    if let Some("fields") = self
                        .member_role(&sig, rule.2.clone(), o.load.column, &rule.1, &start, &best)?
                        .as_deref()
                    {
                        roles.insert("fields".to_string(), (sig.clone(), obs.clone()));
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    fn methods_by_anchor(&mut self, roles: &mut BTreeMap<String, (Sig, Vec<ObsRef>)>) -> Result<(), String> {
        self.reload()?;
        let Some(obj) = self.type_index_of("System", "Object") else {
            return Ok(());
        };
        let _ = self.type_index_of("System", "Boolean");
        let n = self.md.table_count("types")?;
        let taken: Vec<i64> = roles.values().map(|(s, _)| s.1).collect();
        let types_sig = self.types_sig.clone();
        let Some(string_fn) = self.string_fn else { return Ok(()) };
        let target = Expr::Const(string_fn as u64);
        for (sig, obs) in self.signatures() {
            if sig.0 != "HDR" || sig.3 < 16 || taken.contains(&sig.1) || Some(sig.clone()) == types_sig {
                continue;
            }
            let named: Vec<ObsRef> = obs
                .iter()
                .filter(|o| o.consumer == "call" && o.target == target)
                .cloned()
                .collect();
            if named.is_empty() {
                continue;
            }
            let rules = self.rules(&named, None)?;
            for (o, rule) in rules.into_iter().take(8) {
                let trial = format!("_mtrial_{:x}", sig.1);
                let mut cols = BTreeMap::new();
                cols.insert(
                    "name".to_string(),
                    ColumnSpec {
                        at: o.load.column,
                        width: None,
                        steps: spec_rows(&rule.1, 32),
                        key: None,
                        nullable: false,
                    },
                );
                self.put_table(&trial, &sig, rule.2.clone(), cols, None);
                let row = self.first_row_named(&trial, "MemberwiseClone")?;
                self.draft.tables.remove(&trial);
                self.draft.header.remove(&trial);
                let Some(row) = row else { continue };
                for guess in row.saturating_sub(24)..=row {
                    for start in self.start_columns(n, obj, guess)? {
                        let mut starts = Vec::with_capacity(n as usize);
                        for i in 0..n {
                            starts.push(self.decoded_at("types", start.0, start.1, &start.2, None, i)? & M32 as u64);
                        }
                        let Some(best) = self.solve_count_column(n, &starts, start.0)? else {
                            continue;
                        };
                        if self
                            .member_role(&sig, rule.2.clone(), o.load.column, &rule.1, &start, &best)?
                            .as_deref()
                            != Some("methods")
                        {
                            continue;
                        }
                        if self.boolean_methods_ok()? {
                            roles.insert("methods".to_string(), (sig.clone(), obs.clone()));
                            return Ok(());
                        }
                    }
                }
            }
        }
        self.drop_tables(&["methods"]);
        Ok(())
    }

    fn boolean_methods_ok(&mut self) -> Result<bool, String> {
        self.reload()?;
        let Some(b) = self.type_index_of("System", "Boolean") else {
            return Ok(false);
        };
        let types = self.md.types()?.clone();
        let t = &types[b as usize];
        let ms = self.md.methods(t)?;
        let names: Vec<&str> = ms.iter().map(|m| m.name.as_str()).collect();
        Ok(["Parse", "TryParse", "CompareTo"].iter().all(|n| names.contains(n)))
    }

    fn first_row_named(&mut self, table: &str, name: &str) -> Result<Option<u64>, String> {
        self.reload()?;
        let (data, base, size) = self.geom(table)?;
        let limit = (((data.len() as i64 - base) / size as i64).max(0) as u64).min(300_000);
        let mut seen: HashMap<u64, String> = HashMap::new();
        for i in 0..limit {
            let Ok(Some(v)) = self.md.column(table, "name", i as u32, None) else {
                return Ok(None);
            };
            seen.entry(v)
                .or_insert_with(|| self.md.string(v as u32).unwrap_or_default());
            if seen[&v] == name {
                return Ok(Some(i));
            }
            if i == 2000 {
                let good = seen.values().filter(|x| is_ident(x)).count();
                if (good as f64) < 0.5 * seen.len() as f64 {
                    return Ok(None);
                }
            }
        }
        Ok(None)
    }

    fn boolean_fields_row(&mut self, table: &str) -> Result<Option<u64>, String> {
        self.reload()?;
        let (data, base, size) = self.geom(table)?;
        let limit = (((data.len() as i64 - base) / size as i64).max(0) as u64).min(300_000);
        let mut seen: HashMap<u64, String> = HashMap::new();
        let mut names: Vec<String> = Vec::new();
        for i in 0..limit {
            let Ok(Some(v)) = self.md.column(table, "name", i as u32, None) else {
                return Ok(None);
            };
            seen.entry(v)
                .or_insert_with(|| self.md.string(v as u32).unwrap_or_default());
            names.push(seen[&v].clone());
            if names[names.len() - 1] == "m_value" && i >= 6 {
                let mut win: Vec<&str> = names[(i - 6) as usize..=i as usize]
                    .iter()
                    .map(|s| s.as_str())
                    .collect();
                win.sort_unstable();
                let mut want: Vec<&str> = BOOLEAN_FIELDS.to_vec();
                want.sort_unstable();
                if win == want {
                    return Ok(Some(i - 6));
                }
            }
            if i == 2000 {
                let good = seen.values().filter(|x| is_ident(x)).count();
                if (good as f64) < 0.5 * seen.len() as f64 {
                    return Ok(None);
                }
            }
        }
        Ok(None)
    }

    fn start_columns(&self, n: u32, boolean: u32, row: u64) -> Result<Vec<(u64, u32, Vec<Row>)>, String> {
        let (_, _, size) = self.geom("types")?;
        let sample: Vec<u32> = {
            let step = (n / 3000).max(1);
            let mut v = Vec::new();
            let mut i = 0;
            while i < n {
                v.push(i);
                i += step;
            }
            v
        };
        let mut out = Vec::new();
        let mut col = 0u64;
        while col + 4 <= size {
            for op in ["add", "xor"] {
                let r0 = self.raw_u_at("types", boolean as u64, 32, boolean);
                let c = if op == "add" {
                    row.wrapping_sub(r0) & M32 as u64
                } else {
                    row ^ r0
                };
                let mut vals: Vec<u64> = Vec::new();
                for i in &sample {
                    let r = self.raw_u_at("types", col, 32, *i);
                    let v = if op == "add" {
                        r.wrapping_add(c) & M32 as u64
                    } else {
                        r ^ c
                    };
                    if v != M32 as u64 {
                        vals.push(v);
                    }
                }
                if vals.len() <= sample.len() / 2 {
                    continue;
                }
                let asc = vals.windows(2).filter(|w| w[0] <= w[1]).count();
                if (asc as f64) >= 0.97 * (vals.len() - 1) as f64 {
                    out.push((col, 32, vec![Row::c(op, c, 32)]));
                }
            }
            col += 2;
        }
        Ok(out)
    }

    fn member_types(&mut self) -> Result<bool, String> {
        let mut ok = true;
        for role in ["fields", "methods"] {
            let col = if role == "fields" { "type" } else { "return_type" };
            let Some((sig, obs)) = self.member_obs.get(role).cloned() else {
                ok = false;
                continue;
            };
            let mut done = false;
            let table_key = self.draft.tables.get(role).and_then(|t| t.key.clone());
            let table_key_json = table_key.as_ref().map(|k| key_spec(k));
            let cands = self.type_index_candidates(&obs, false, table_key.as_deref())?;
            for (c, _o, steps, key) in cands {
                let own = key.as_ref().map(|k| key_spec(k));
                let mut variants: Vec<Option<Json>> = Vec::new();
                if let Some(o) = &own {
                    if Some(o) != table_key_json.as_ref() {
                        variants.push(Some(o.clone()));
                    }
                }
                variants.push(None);
                for v in variants {
                    let spec = ColumnSpec {
                        at: c,
                        width: None,
                        steps: spec_rows(&steps, 32),
                        key: v.clone(),
                        nullable: false,
                    };
                    if let Some(t) = self.draft.tables.get_mut(role) {
                        t.columns.insert(col.to_string(), spec);
                    }
                    let good = if role == "fields" {
                        self.field_type_ok()?
                    } else {
                        self.return_type_ok()?
                    };
                    if good {
                        self.d.put(
                            &format!("tables.{role}.{col}"),
                            c,
                            "type-index column confirmed on known members".into(),
                        );
                        done = true;
                        break;
                    }
                    if let Some(t) = self.draft.tables.get_mut(role) {
                        t.columns.remove(col);
                    }
                }
                if done {
                    break;
                }
            }
            if !done {
                if let Some(at) = self.solve_type_column(role, col)? {
                    self.d.put(
                        &format!("tables.{role}.{col}"),
                        at,
                        "solved from Boolean's members, confirmed on known members".into(),
                    );
                    done = true;
                }
            }
            if !done {
                ok = false;
                self.d.fail(
                    &format!("tables.{role}.{col}"),
                    "no type-index column passes the known-member check".into(),
                );
                let _ = sig;
            }
        }
        Ok(ok)
    }

    fn field_type_ok(&mut self) -> Result<bool, String> {
        self.reload()?;
        let Some(b) = self.type_index_of("System", "Boolean") else {
            return Ok(false);
        };
        let types = self.md.types()?.clone();
        let fs = self.md.fields(&types[b as usize])?;
        if fs.is_empty() {
            return Ok(false);
        }
        let last = self.md.type_name(fs[fs.len() - 1].type_index, false)?;
        let first = self.md.type_name(fs[0].type_index, false)?;
        Ok(last == "bool" && first == "string")
    }

    fn return_type_ok(&mut self) -> Result<bool, String> {
        self.reload()?;
        let Some(b) = self.type_index_of("System", "Boolean") else {
            return Ok(false);
        };
        let types = self.md.types()?.clone();
        let ms = self.md.methods(&types[b as usize])?;
        let mut map: HashMap<String, i64> = HashMap::new();
        for m in &ms {
            map.insert(m.name.clone(), m.return_type);
        }
        for (n, want) in [("GetHashCode", "int"), ("Equals", "bool"), ("ToString", "string")] {
            let Some(rt) = map.get(n) else { return Ok(false) };
            if *rt < 0 || self.md.type_name(*rt as u32, false)? != want {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn solve_type_column(&mut self, role: &str, col: &str) -> Result<Option<u64>, String> {
        self.reload()?;
        let Some(b) = self.type_index_of("System", "Boolean") else {
            return Ok(None);
        };
        let kind = if role == "fields" { "field" } else { "method" };
        let st = self.md.column("types", &format!("{kind}_start"), b, None)?.unwrap_or(0);
        let ct = self.md.column("types", &format!("{kind}_count"), b, None)?.unwrap_or(0);
        let anchors = type_anchors(role);
        let mut rows: Vec<(u32, u64)> = Vec::new();
        for j in 0..ct {
            let idx = st + j;
            let Some(v) = self.md.column(role, "name", idx as u32, None)? else {
                continue;
            };
            let name = self.md.string(v as u32).unwrap_or_default();
            if let Some(k) = anchors.get(name.as_str()) {
                rows.push((idx as u32, *k as u64));
            }
        }
        if rows.len() < 3 {
            return Ok(None);
        }
        let (blob, count) = self.type_array()?;
        let size = self.md.type_size();
        let at = TYPE_LAYOUTS
            .iter()
            .find(|(s, _)| *s == size)
            .map(|(_, a)| *a)
            .unwrap_or(10) as usize;
        let mut by_kind: HashMap<u8, Vec<u64>> = HashMap::new();
        for i in 0..count {
            let k = blob[size as usize * i as usize + at];
            by_kind.entry(k).or_default().push(i);
        }
        let (_, _, tsize) = self.geom(role)?;
        let name_at = self
            .draft
            .tables
            .get(role)
            .and_then(|t| t.columns.get("name"))
            .map(|c| c.at)
            .unwrap_or(0);
        let keyed = self.draft.tables.get(role).and_then(|t| t.key.clone()).is_some();
        let mut cat = 0u64;
        let forms = if keyed {
            forms32()
        } else {
            vec![("xor".into(), "c".into(), "xor".into(), "c".into())]
        };
        while cat + 4 <= tsize {
            if (cat as i64 - name_at as i64).abs() < 4 {
                cat += 2;
                continue;
            }
            let mut raw: HashMap<u32, u64> = HashMap::new();
            let mut keys: HashMap<u32, u64> = HashMap::new();
            for (r, _) in &rows {
                raw.insert(*r, self.raw_u_at(role, cat, 32, *r));
                keys.insert(*r, self.md.record_key(role, *r)?.unwrap_or(0));
            }
            let (r0, k0) = rows[0];
            for (o1, a1, o2, a2) in &forms {
                let dec = |r: u32, c: u64| -> u64 {
                    let v = raw[&r];
                    let k = keys[&r];
                    op32(o2)(
                        op32(o1)(v, if a1 == "k" { k } else { c }),
                        if a2 == "k" { k } else { c },
                    )
                };
                let targets = by_kind.get(&(k0 as u8)).cloned().unwrap_or_default();
                for target in targets {
                    let c = if a2 == "c" {
                        solve32_op(o2)(op32(o1)(raw[&r0], keys[&r0]), target)
                    } else {
                        solve32_op(o1)(raw[&r0], undo32_op(o2)(target, keys[&r0]))
                    };
                    let good = rows.iter().all(|(r, k)| {
                        let v = dec(*r, c);
                        v < count && blob[size as usize * v as usize + at] == *k as u8
                    });
                    if !good {
                        continue;
                    }
                    let steps = if keyed {
                        vec![
                            if a1 == "k" { Row::k(o1, 32) } else { Row::c(o1, c, 32) },
                            if a2 == "k" { Row::k(o2, 32) } else { Row::c(o2, c, 32) },
                        ]
                    } else {
                        vec![Row::c("xor", c, 32)]
                    };
                    if let Some(t) = self.draft.tables.get_mut(role) {
                        t.columns.insert(
                            col.to_string(),
                            ColumnSpec {
                                at: cat,
                                width: None,
                                steps: spec_rows(&steps, 32),
                                key: None,
                                nullable: false,
                            },
                        );
                    }
                    let check = if role == "fields" {
                        self.field_type_ok()?
                    } else {
                        self.return_type_ok()?
                    };
                    if check {
                        return Ok(Some(cat));
                    }
                    if let Some(t) = self.draft.tables.get_mut(role) {
                        t.columns.remove(col);
                    }
                }
            }
            cat += 2;
        }
        Ok(None)
    }

    fn property_accessors(&mut self) -> Result<bool, String> {
        self.reload()?;
        let data: Vec<u8> = self.geom("properties")?.0.to_vec();
        let (base, size) = {
            let g = self.geom("properties")?;
            (g.1, g.2)
        };
        let total = self.md.table_count("properties")?;
        let key_steps = self.draft.tables.get("properties").and_then(|t| t.key.clone());
        let key_fn = {
            let compiled = key_steps.as_ref().map(|k| compile_rows(k)).transpose()?;
            move |i: u32| -> u64 {
                match &compiled {
                    Some(steps) => chain::apply(steps, i as u64, None, 64) & M32 as u64,
                    None => 0,
                }
            }
        };
        let _ = total;
        let mut samples: Vec<(u32, String, Vec<String>)> = Vec::new();
        let types = self.md.types()?.clone();
        for ty in types.iter().take(4000) {
            let cnt = self.md.column("types", "property_count", ty.index, None)?.unwrap_or(0);
            if cnt == 0 {
                continue;
            }
            let start = self.md.column("types", "property_start", ty.index, None)?.unwrap_or(0);
            let ms = self.md.methods(ty)?;
            let names: Vec<String> = ms.iter().map(|m| m.name.clone()).collect();
            for j in 0..cnt {
                let idx = (start + j) as u32;
                let nm = match self.md.column("properties", "name", idx, None)? {
                    Some(v) => self.md.string(v as u32).unwrap_or_default(),
                    None => String::new(),
                };
                samples.push((idx, nm, names.clone()));
            }
            if samples.len() > 400 {
                break;
            }
        }
        let name_at = self
            .draft
            .tables
            .get("properties")
            .and_then(|t| t.columns.get("name"))
            .map(|c| c.at)
            .unwrap_or(0);
        let forms = forms16();
        let dbg = std::env::var_os("SG_DEBUG").is_some();
        if dbg {
            let anchors = samples
                .iter()
                .filter(|(_, n, names)| names.iter().any(|x| x == &format!("get_{n}")))
                .count();
            eprintln!(
                "[dbg] props: samples={} anchors_get={} name_at={name_at:#x} size={size} base={base:#x} hdr={:#x}",
                samples.len(),
                anchors,
                self.md.header("properties").unwrap_or(-1)
            );
            for (pi, n, names) in samples.iter().take(3) {
                let r8 = {
                    let pos = base + size as i64 * (*pi as i64) + 8;
                    le_u64(&data, pos as usize, 2)
                };
                eprintln!(
                    "[dbg]   pi={pi} name={n:?} want={:?} raw8={r8:#x} k={:#x}",
                    names.iter().position(|x| *x == format!("get_{n}")),
                    key_fn(*pi) & 0xFFFF
                );
            }
        }
        let mut ok = 0;
        for (role, prefix) in [("get", "get_"), ("set", "set_")] {
            let mut best: Option<(u64, f64, u64)> = None;
            let mut at = 0u64;
            while at + 2 <= size {
                if name_at >= 2 && at + 2 > name_at.saturating_sub(2) && at < name_at + 4 {
                    at += 2;
                    continue;
                }
                for form in &forms {
                    if let Some((c, score)) = solve16(&data, base, size, &key_fn, at, form, &samples, prefix) {
                        if dbg && at == 8 && score > 0.5 {
                            eprintln!("[dbg] at=8 form={form:?} c={c:#x} score={score:.3}");
                        }
                        if best.as_ref().map(|b| score > b.1).unwrap_or(true) {
                            best = Some((at, score, c));
                        }
                    }
                }
                at += 2;
            }
            let Some((at, score, c)) = best else {
                self.d.fail(
                    &format!("tables.properties.{role}"),
                    "no 16-bit column resolves accessors by name".into(),
                );
                continue;
            };
            if dbg {
                eprintln!("[dbg] props {role}: at={at:#x} score={score:.3} c={c:#x}");
            }
            if score < 0.95 {
                self.d.fail(
                    &format!("tables.properties.{role}"),
                    "no 16-bit column resolves accessors by name".into(),
                );
                continue;
            }
            let form = {
                // 重新找出达到该分数的那条 form，用于写 steps。
                let mut found = None;
                for f in &forms {
                    if let Some((cc, sc)) = solve16(&data, base, size, &key_fn, at, f, &samples, prefix) {
                        if cc == c && (sc - score).abs() < 1e-9 {
                            found = Some(f.clone());
                            break;
                        }
                    }
                }
                found.unwrap_or_else(|| ("xor".into(), "c".into(), "xor".into(), "c".into()))
            };
            let (o1, a1, o2, a2) = form;
            let steps = vec![
                if a1 == "k" { Row::k(&o1, 16) } else { Row::c(&o1, c, 16) },
                if a2 == "k" { Row::k(&o2, 16) } else { Row::c(&o2, c, 16) },
            ];
            if let Some(t) = self.draft.tables.get_mut("properties") {
                t.columns.insert(
                    role.to_string(),
                    ColumnSpec {
                        at,
                        width: Some(16),
                        steps,
                        key: None,
                        nullable: true,
                    },
                );
            }
            self.d.put(
                &format!("tables.properties.{role}"),
                at,
                format!("{:.1}% of {prefix}* accessors resolve by name", score * 100.0),
            );
            ok += 1;
        }
        Ok(ok == 2)
    }
}

const BOOLEAN_FIELDS: [&str; 7] = [
    "TrueString",
    "FalseString",
    "True",
    "False",
    "TrueLiteral",
    "FalseLiteral",
    "m_value",
];

fn type_anchors(role: &str) -> HashMap<&'static str, u32> {
    let mut m = HashMap::new();
    if role == "fields" {
        for (k, v) in [
            ("TrueString", 0x0Eu32),
            ("FalseString", 0x0E),
            ("TrueLiteral", 0x0E),
            ("FalseLiteral", 0x0E),
            ("True", 0x08),
            ("False", 0x08),
            ("m_value", 0x02),
        ] {
            m.insert(k, v);
        }
    } else {
        for (k, v) in [
            ("GetHashCode", 0x08u32),
            ("Equals", 0x02),
            ("ToString", 0x0E),
            ("Parse", 0x02),
            ("CompareTo", 0x08),
        ] {
            m.insert(k, v);
        }
    }
    m
}

// ---------------------------------------------------------------- 泛型实例表

impl Builder {
    fn generic_probes(&mut self) -> Result<Vec<u64>, String> {
        self.reload()?;
        let types = self.md.types()?.clone();
        let mut out = Vec::new();
        'outer: for ty in types.iter().take(3000) {
            if ty.field_count == 0 {
                continue;
            }
            for f in self.md.fields(ty)? {
                let it = self.md.il2cpp_type(f.type_index)?;
                if it.kind == 0x15 {
                    out.push(it.data);
                    if out.len() > 300 {
                        break 'outer;
                    }
                }
            }
        }
        Ok(out)
    }

    fn generic_arity_ok(&mut self) -> Result<bool, String> {
        let probes = self.generic_probes()?;
        if probes.is_empty() {
            return Ok(false);
        }
        let mut good = 0usize;
        for p in &probes {
            if let Ok((tdi, args)) = self.md.generic_class(*p as u32) {
                if let Ok(name) = self.md.typedef_name(tdi, false) {
                    if let Some((_, rest)) = name.split_once('`') {
                        if rest.chars().all(|c| c.is_ascii_digit()) && rest.parse::<usize>().ok() == Some(args.len()) {
                            good += 1;
                        }
                    }
                }
            }
        }
        Ok((good as f64) / (probes.len() as f64) > 0.8)
    }

    fn generic_classes(&mut self) -> Result<bool, String> {
        self.reload()?;
        let probes = self.generic_probes()?;
        let mut sigs = self.signatures();
        sigs.sort_by_key(|(s, _)| if s.0 == "STARTUP" { 0 } else { 1 });
        let taken: Vec<u64> = self.draft.header.values().map(|h| h.slot).collect();
        for (sig, obs) in sigs {
            if sig.3 != 8 || (sig.0 != "STARTUP" && sig.0 != "HDR") {
                continue;
            }
            if taken.contains(&(sig.1 as u64)) {
                continue;
            }
            let mut per_col: BTreeMap<u64, Vec<(Option<Vec<Row>>, Vec<Row>)>> = BTreeMap::new();
            per_col.insert(0, vec![(None, Vec::new())]);
            per_col.insert(4, vec![(None, Vec::new())]);
            for (o, rule) in self.rules(&obs, None)? {
                if (o.load.column == 0 || o.load.column == 4) && o.load.width == 32 {
                    let steps: Vec<Row> = rule
                        .1
                        .iter()
                        .filter(|r| r.op != "sx" && r.op != "trunc")
                        .cloned()
                        .collect();
                    if let Some(v) = per_col.get_mut(&o.load.column) {
                        v.push((rule.2.clone(), steps));
                    }
                }
            }
            let mut layouts: Vec<(u64, u64, Option<Vec<Row>>, Vec<Row>, Option<Vec<Row>>, Vec<Row>)> = Vec::new();
            for (inst_at, type_at) in [(0u64, 4u64), (4, 0)] {
                for (ik, isteps) in &per_col[&inst_at] {
                    for (tk, tsteps) in &per_col[&type_at] {
                        if ik.is_none() || tk.is_none() || ik == tk {
                            layouts.push((inst_at, type_at, ik.clone(), isteps.clone(), tk.clone(), tsteps.clone()));
                        }
                    }
                }
            }
            for (inst_at, type_at, ik, isteps, tk, tsteps) in layouts.into_iter().take(16) {
                let mut cols = BTreeMap::new();
                let mut inst = ColumnSpec::at(inst_at);
                if !isteps.is_empty() {
                    inst.steps = spec_rows(&isteps, 32);
                }
                let mut typ = ColumnSpec::at(type_at);
                if !tsteps.is_empty() {
                    typ.steps = spec_rows(&tsteps, 32);
                }
                cols.insert("inst".to_string(), inst);
                cols.insert("type".to_string(), typ);
                self.put_table("generic_classes", &sig, ik.clone().or(tk.clone()), cols, None);
                self.reload()?;
                let mut good = 0usize;
                for p in &probes {
                    if let Ok((tdi, args)) = self.md.generic_class(*p as u32) {
                        if let Ok(name) = self.md.typedef_name(tdi, false) {
                            if let Some((_, rest)) = name.split_once('`') {
                                if rest.chars().all(|c| c.is_ascii_digit())
                                    && rest.parse::<usize>().ok() == Some(args.len())
                                {
                                    good += 1;
                                }
                            }
                        }
                    }
                }
                if !probes.is_empty() && (good as f64) / (probes.len() as f64) > 0.8 {
                    self.d.put(
                        "tables.generic_classes",
                        sig.1 as u64,
                        "startup table whose generic instance / type pair resolves field types".into(),
                    );
                    return Ok(true);
                }
                self.drop_tables(&["generic_classes"]);
            }
        }
        if self.generic_classes_by_anchor()? {
            return Ok(true);
        }
        self.d.fail(
            "tables.generic_classes",
            "no startup table resolves generic field types".into(),
        );
        Ok(false)
    }

    fn generic_classes_by_anchor(&mut self) -> Result<bool, String> {
        self.reload()?;
        let types = self.md.types()?.clone();
        let mut by: HashMap<(String, String), u32> = HashMap::new();
        for t in types.iter() {
            by.insert((t.namespace.clone(), t.name.clone()), t.index);
        }
        let anchors: [((&str, &str, &str), (&str, &str)); 3] = [
            (
                ("System", "AppContext", "s_switchMap"),
                ("System.Collections.Generic", "Dictionary`2"),
            ),
            (
                ("System", "AggregateException", "m_innerExceptions"),
                ("System.Collections.ObjectModel", "ReadOnlyCollection`1"),
            ),
            (("System", "Lazy`1", "m_valueFactory"), ("System", "Func`1")),
        ];
        let mut known: Vec<(u64, u32)> = Vec::new();
        for ((ns, tn, fn_), (wns, wtn)) in anchors {
            let Some(owner) = by.get(&(ns.to_string(), tn.to_string())).copied() else {
                continue;
            };
            let Some(target) = by.get(&(wns.to_string(), wtn.to_string())).copied() else {
                continue;
            };
            let Ok(fields) = self.md.fields(&types[owner as usize]) else {
                continue;
            };
            for f in fields {
                if f.name != fn_ {
                    continue;
                }
                if self.md.il2cpp_type(f.type_index)?.kind == 0x15 {
                    known.push((self.md.il2cpp_type(f.type_index)?.data, target));
                }
                break;
            }
        }
        if known.len() < 2 {
            return Ok(false);
        }
        let (p0, t0) = known[0];
        let rest: Vec<(u64, u32)> = known[1..].to_vec();
        let needle = t0.to_le_bytes();
        for file in ["startup", "global"] {
            let raw: Vec<u8> = if file == "startup" {
                self.md.startup().to_vec()
            } else {
                self.md.global().to_vec()
            };
            let mut from = 0usize;
            while let Some(rel) = find_all(&raw[from..], &needle).first().copied() {
                let pos = from + rel;
                for (type_at, inst_at) in [(0i64, 4i64), (4, 0)] {
                    let base = pos as i64 - type_at - 8 * p0 as i64;
                    if base < 0 {
                        continue;
                    }
                    let mut ok = true;
                    for (p, t) in &rest {
                        let at = base + 8 * *p as i64 + type_at;
                        if at + 4 > raw.len() as i64 {
                            ok = false;
                            break;
                        }
                        if le_u64(&raw, at as usize, 4) as u32 != *t {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        continue;
                    }
                    let mut cols = BTreeMap::new();
                    cols.insert("inst".to_string(), ColumnSpec::at(inst_at as u64));
                    cols.insert("type".to_string(), ColumnSpec::at(type_at as u64));
                    let mut spec = TableSpec::new("generic_classes", 8);
                    spec.columns = cols;
                    spec.offset_value = Some(base as u64);
                    if file == "startup" {
                        spec.file = Some("startup".into());
                    }
                    self.draft.tables.insert("generic_classes".into(), spec);
                    self.reload()?;
                    if self.generic_arity_ok()? {
                        self.d.put(
                            "tables.generic_classes",
                            base as u64,
                            format!(
                                "{file} table where AppContext, AggregateException and Lazy`1 fields resolve to their BCL generics"
                            ),
                        );
                        return Ok(true);
                    }
                    self.draft.tables.remove("generic_classes");
                }
                from = pos + 1;
                if from >= raw.len() {
                    break;
                }
            }
        }
        Ok(false)
    }
}

// ---------------------------------------------------------------- 默认值/令牌/用法

impl Builder {
    fn anchored_states(&self, text: &[u8]) -> Result<Vec<(u32, State)>, String> {
        let mut m = self.machine()?;
        m.trace = true;
        let mut out = Vec::new();
        for rva in find_cstrings(&self.md.exe, text) {
            for rf in rip_refs(&self.md.exe, rva) {
                let Some(fn_rva) = self.md.exe.funcs().ok().and_then(|f| f.of(rf)) else {
                    continue;
                };
                for pol in 0..64u64 {
                    let mut regs: HashMap<String, Expr> = HashMap::new();
                    regs.insert("rcx".into(), x86sym::sym("arg0"));
                    regs.insert("rdx".into(), x86sym::sym("arg1"));
                    if let Ok(st) = m.run(fn_rva, regs, 500, &HashMap::new(), Some(pol)) {
                        out.push((fn_rva, st));
                    }
                }
            }
        }
        m.trace = false;
        Ok(out)
    }

    fn field_defaults(&mut self) -> Result<bool, String> {
        let states = self.anchored_states(b"Attempting to get raw constant value for field of type %d")?;
        if states.is_empty() {
            self.d.fail(
                "tables.field_defaults",
                "GetRawConstantValue anchor string not referenced".into(),
            );
            return Ok(false);
        }
        let mut cands: Vec<(u64, Vec<HStep>)> = exprs::header_exprs(&states).into_iter().collect();
        cands.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.len().cmp(&b.1.len())));
        self.reload()?;
        let types = self.md.types()?.clone();
        let nfields = types
            .iter()
            .filter(|t| t.field_count > 0 && t.field_start < 10_000_000)
            .map(|t| t.field_start + t.field_count)
            .max()
            .unwrap_or(0);
        let Some(mhy) = self.d.get("exe.mhy").map(|f| f.value as u32) else {
            return Ok(false);
        };
        let hdr = self.draft.global_header.unwrap_or(0) as i64;
        let g = self.md.global().to_vec();
        let mut found: Vec<(u64, Vec<HStep>, BTreeMap<String, ColumnSpec>)> = Vec::new();
        for (slot, steps) in &cands {
            let raw = self.md.exe.u32(mhy.wrapping_add(*slot as u32)).unwrap_or(0);
            let compiled = compile_rows(&hsteps_to_rows(steps))?;
            let off = chain::signed(chain::apply(&compiled, raw as u64, None, 32), 32);
            let base = hdr + off;
            if base < 0 || base as usize >= g.len().saturating_sub(12 * 64) {
                continue;
            }
            let mut rows: Vec<[i32; 3]> = Vec::new();
            for i in 0..64 {
                let p = base as usize + 12 * i;
                rows.push([
                    le_u64(&g, p, 4) as u32 as i32,
                    le_u64(&g, p + 4, 4) as u32 as i32,
                    le_u64(&g, p + 8, 4) as u32 as i32,
                ]);
            }
            for (f, dc, ty) in [
                (0usize, 1usize, 2usize),
                (0, 2, 1),
                (1, 0, 2),
                (1, 2, 0),
                (2, 0, 1),
                (2, 1, 0),
            ] {
                let in_range = rows
                    .iter()
                    .all(|r| r[f] >= 0 && (r[f] as u32) < nfields && r[ty] >= -1 && (r[ty] as u32) < 4_000_000);
                if !in_range {
                    continue;
                }
                if !rows.windows(2).all(|w| w[0][f] < w[1][f]) {
                    continue;
                }
                let mut cols = BTreeMap::new();
                cols.insert("field".to_string(), ColumnSpec::at(4 * f as u64));
                cols.insert("data".to_string(), ColumnSpec::at(4 * dc as u64));
                cols.insert("type".to_string(), ColumnSpec::at(4 * ty as u64));
                found.push((*slot, steps.clone(), cols));
            }
        }
        if found.is_empty() {
            self.d.fail(
                "tables.field_defaults",
                "no header entry points at sorted {field, data, type} records".into(),
            );
            return Ok(false);
        }
        let count = exprs::size_candidates(&states).into_iter().find_map(|c| {
            let r = c.ratio;
            if (r - 12.0).abs() < 0.01 || (r - 1.5).abs() < 0.01 {
                Some((c.slot, c.header))
            } else {
                None
            }
        });
        let Some((cslot, chdr)) = count else {
            self.d
                .fail("tables.field_defaults", "no size header divided by 12".into());
            return Ok(false);
        };
        self.header_entry("field_defaults_size", cslot, &chdr);
        for (slot, steps, columns) in &found {
            self.header_entry("field_defaults", *slot, steps);
            let mut spec = TableSpec::new("field_defaults", 12);
            spec.columns = columns.clone();
            spec.count = Some("field_defaults_size".into());
            self.draft.tables.insert("field_defaults".into(), spec);
        }
        let first_slot = found[0].0;
        for (dslot, dsteps) in &cands {
            if *dslot == first_slot {
                continue;
            }
            self.header_entry("default_data", *dslot, dsteps);
            self.reload()?;
            let Some(boolean) = self.known("System", "Boolean")? else {
                continue;
            };
            let types = self.md.types()?.clone();
            let fields = self.md.fields(&types[boolean as usize])?;
            let defaults = self.md.default_values()?;
            let mut consts: HashMap<String, Json> = HashMap::new();
            for f in &fields {
                if let Ok(Some(v)) = self.md.constant(f.index, &defaults) {
                    consts.insert(f.name.clone(), v);
                }
            }
            let is_one = |k: &str, v: &Json| -> bool {
                match (consts.get(k), v) {
                    (Some(Json::Int(x)), Json::Int(y)) => x == y,
                    _ => false,
                }
            };
            let s_true = consts
                .get("TrueLiteral")
                .and_then(|v| v.as_str().map(|s| s.to_string()));
            let s_false = consts
                .get("FalseLiteral")
                .and_then(|v| v.as_str().map(|s| s.to_string()));
            if is_one("True", &Json::Int(1)) && s_true.as_deref() == Some("True") && s_false.as_deref() == Some("False")
            {
                self.d.put(
                    "tables.field_defaults",
                    first_slot,
                    "sorted {field, data, type} records".into(),
                );
                self.d.put(
                    "header.default_data",
                    *dslot,
                    "Boolean.True == 1 and TrueLiteral == 'True'".into(),
                );
                return Ok(true);
            }
        }
        self.drop_tables(&["default_data"]);
        self.d.fail(
            "header.default_data",
            "no header entry decodes Boolean's constants".into(),
        );
        Ok(false)
    }

    fn field_tokens(&mut self) -> Result<bool, String> {
        self.reload()?;
        let taken: Vec<u64> = self.draft.header.values().map(|h| h.slot).collect();
        let obs = self.obs.clone();
        for o in obs {
            let t = &o.load;
            if t.base != "HDR" || t.stride != 4 || t.slot < 0 || taken.contains(&(t.slot as u64)) {
                continue;
            }
            let Some(index) = t.index.as_ref() else {
                continue;
            };
            let inner: Vec<Expr> = exprs::leaves_of(index)
                .into_iter()
                .filter(|x| matches!(x, Expr::Ld { .. }) && exprs::parse_table_load(x).is_some())
                .collect();
            if inner.len() != 1 {
                continue;
            }
            let Some(ranges) = exprs::parse_table_load(&inner[0]) else {
                continue;
            };
            if ranges.stride < 8 || ranges.index.is_none() {
                continue;
            }
            let Some(ranges_index) = ranges.index.as_ref() else {
                continue;
            };
            let deeper: Vec<Expr> = exprs::leaves_of(ranges_index)
                .into_iter()
                .filter(|x| matches!(x, Expr::Ld { .. }) && exprs::parse_table_load(x).is_some())
                .collect();
            if deeper.len() != 1 {
                continue;
            }
            let Some(per_type) = exprs::parse_table_load(&deeper[0]) else {
                continue;
            };
            self.header_entry("field_tokens", t.slot as u64, &t.header_steps);
            self.header_entry("token_ranges", ranges.slot as u64, &ranges.header_steps);
            self.header_entry("type_token_index", per_type.slot as u64, &per_type.header_steps);
            let mut ft = TableSpec::new("field_tokens", 4);
            ft.columns = BTreeMap::new();
            self.draft.tables.insert("field_tokens".into(), ft);
            let mut tti = TableSpec::new("type_token_index", per_type.stride);
            tti.columns = BTreeMap::new();
            self.draft.tables.insert("type_token_index".into(), tti);
            let mut tr = TableSpec::new("token_ranges", ranges.stride);
            tr.columns
                .insert("field_token_start".into(), ColumnSpec::at(ranges.column));
            self.draft.tables.insert("token_ranges".into(), tr);
            self.reload()?;
            let Some(boolean) = self.known("System", "Boolean")? else {
                continue;
            };
            let types = self.md.types()?.clone();
            let bfields = self.md.fields(&types[boolean as usize])?;
            let mut offs: HashMap<String, Option<u32>> = HashMap::new();
            for f in &bfields {
                offs.insert(f.name.clone(), f.offset);
            }
            let remote = self.known("", "RemoteClass")?;
            let remote_ok = match remote {
                None => true,
                Some(r) => {
                    let f = self.md.fields(&types[r as usize])?;
                    let v: Vec<Option<u32>> = f.iter().map(|x| x.offset).collect();
                    v == vec![Some(0x10), Some(0x18), Some(0x20), Some(0x28), Some(0x30)]
                }
            };
            if offs.get("m_value").copied().flatten() == Some(0x10) && remote_ok {
                self.d.put(
                    "tables.field_tokens",
                    (t.slot as u64) << 32 | (ranges.slot as u64),
                    "Boolean.m_value at 0x10, RemoteClass at 0x10..0x30".into(),
                );
                return Ok(true);
            }
            self.drop_tables(&["field_tokens", "token_ranges", "type_token_index"]);
        }
        self.d.fail(
            "tables.field_tokens",
            "no token table chain yields known field offsets".into(),
        );
        Ok(false)
    }

    fn metadata_initializer(&self) -> Option<u32> {
        let mut counts: HashMap<u32, usize> = HashMap::new();
        for (s, buf) in exec_sections(&self.md.exe) {
            if s.name != "il2cpp" {
                continue;
            }
            let mut i = 0usize;
            while i + 6 <= buf.len() {
                if buf[i] == 0xB9 {
                    let p = i + 5;
                    if p + 5 <= buf.len() && buf[p] == 0xE8 {
                        let rel = le_i32(buf, p + 1);
                        let t = (s.vaddr as i64 + p as i64 + 5 + rel as i64) as u32;
                        *counts.entry(t).or_insert(0) += 1;
                    }
                }
                i += 1;
            }
        }
        counts.into_iter().max_by_key(|(_, v)| *v).map(|(k, _)| k)
    }

    fn switch_cases(&self, fn_rva: u32) -> Result<Vec<(u32, u32, State)>, String> {
        let mut m = self.machine()?;
        m.trace = true;
        for pol in 0..64u64 {
            let mut regs: HashMap<String, Expr> = HashMap::new();
            regs.insert("rcx".into(), x86sym::sym("arg0"));
            let st = match m.run(fn_rva, regs, 600, &HashMap::new(), Some(pol)) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let jumps: Vec<&Event> = st.events.iter().filter(|e| e.kind == "jmp").collect();
            let Some(last) = jumps.last() else {
                continue;
            };
            let Some(target) = last.target.as_ref() else {
                continue;
            };
            let table = x86sym::walk(target).into_iter().find(|x| {
                if let Expr::Const(v) = x {
                    let rva = *v as u32;
                    self.md.exe.pe.section_of(rva).map(|s| s.executable).unwrap_or(false)
                } else {
                    false
                }
            });
            let table = match table {
                Some(Expr::Const(v)) => v as u32,
                _ => continue,
            };
            let mut bound: Option<u64> = None;
            for ev in &st.events {
                if ev.kind == "op" && ev.target == Some(Expr::Sym("cmp".into())) {
                    if let Some(Expr::Const(v)) = ev.value2.as_ref() {
                        if *v < 64 {
                            bound = Some(*v);
                        }
                    }
                }
            }
            let Some(bound) = bound else { continue };
            let mut cases = Vec::new();
            for k in 0..=bound as u32 {
                let raw = self
                    .md
                    .exe
                    .read(table.wrapping_add(4 * k), 4)
                    .map(|b| le_i32(b, 0))
                    .unwrap_or(0);
                let case = (table as i64 + raw as i64) as u32;
                let st2 = State {
                    regs: st.regs.clone(),
                    mem: st.mem.clone(),
                    ..State::default()
                };
                match m.resume(st2, case, 400, &HashMap::new(), None) {
                    Ok(s) => cases.push((k, case, s)),
                    Err(_) => cases.push((k, case, State::default())),
                }
            }
            m.trace = false;
            return Ok(cases);
        }
        m.trace = false;
        Ok(Vec::new())
    }
}

// ---------------------------------------------------------------- 用法表与字面量

impl Builder {
    fn usage_lists(&mut self, found: &(ObsRef, Expr)) -> Result<bool, String> {
        let (o, lists_load) = found;
        let Some(lt) = exprs::parse_table_load(lists_load) else {
            self.d.fail("tables.usage_lists", "list boundary is not a table".into());
            return Ok(false);
        };
        let mut keep: HashSet<Expr> = HashSet::new();
        keep.insert(lists_load.clone());
        if let Some(idx) = lt.index.as_ref() {
            for x in exprs::leaves_of(idx) {
                keep.insert(x);
            }
        }
        let Some(index) = o.load.index.as_ref() else {
            self.d.fail("tables.usage_lists", "list boundary is not a chain".into());
            return Ok(false);
        };
        let mut env: HashMap<Expr, u64> = HashMap::new();
        for x in exprs::leaves_of(index) {
            if !keep.contains(&x) {
                env.insert(x, 0);
            }
        }
        let idx = exprs::substitute(index, &env);
        let Ok((steps, keys)) = linearize_rows(&idx, &|x: &Expr| *x == *lists_load) else {
            self.d.fail("tables.usage_lists", "list boundary is not a chain".into());
            return Ok(false);
        };
        let mut key: Option<Vec<Row>> = None;
        if !keys.is_empty() {
            let Some(lt_index) = lt.index.as_ref() else {
                self.d.fail(
                    "tables.usage_lists",
                    "list key does not depend on the list index alone".into(),
                );
                return Ok(false);
            };
            match linearize_rows(&keys[0], &|x: &Expr| *x == *lt_index) {
                Ok((ks, more)) if more.is_empty() => key = Some(ks),
                _ => {
                    self.d.fail(
                        "tables.usage_lists",
                        "list key does not depend on the list index alone".into(),
                    );
                    return Ok(false);
                }
            }
        }
        let sig: Sig = ("HDR".into(), lt.slot, lt.header_steps.clone(), lt.stride);
        let mut cols = BTreeMap::new();
        cols.insert(
            "boundary".to_string(),
            ColumnSpec {
                at: lt.column,
                width: None,
                steps: spec_rows(&steps, 32),
                key: None,
                nullable: false,
            },
        );
        self.put_table("usage_lists", &sig, key, cols, None);
        self.reload()?;
        let mut firsts = Vec::new();
        for i in 0..64u32 {
            firsts.push(self.md.column("usage_lists", "boundary", i, None)?.unwrap_or(0));
        }
        let asc = firsts.windows(2).all(|w| w[0] <= w[1]);
        if firsts[0] != 0 || !asc {
            self.drop_tables(&["usage_lists"]);
            self.d
                .fail("tables.usage_lists", "boundaries do not start at 0 and ascend".into());
            return Ok(false);
        }
        self.d.put(
            "tables.usage_lists",
            sig.1 as u64,
            "cumulative boundaries from 0".into(),
        );
        Ok(true)
    }

    fn usage_arrays(&mut self, cases: &[(u32, u32, State)]) -> Result<bool, String> {
        for shift in [0u32, 1u32] {
            let mut arrays: BTreeMap<String, UsageArray> = BTreeMap::new();
            for (k, _case, st) in cases {
                let kind = k + shift;
                let Some(name) = usage_kind(kind) else {
                    continue;
                };
                for ev in &st.events {
                    for e in exprs::event_exprs(ev) {
                        for x in x86sym::walk(&e) {
                            let Expr::Ld { size, addr } = &x else {
                                continue;
                            };
                            if *size != 8 {
                                continue;
                            }
                            let Expr::Op { name: op, a, b, .. } = &**addr else {
                                continue;
                            };
                            if op != "add" || **a != Expr::Sym("USAGES".into()) {
                                continue;
                            }
                            let Some(b) = b.as_ref() else { continue };
                            if let Expr::Const(v) = &**b {
                                arrays.entry(name.to_string()).or_insert(UsageArray { kind, at: *v });
                            }
                        }
                    }
                }
            }
            if arrays.contains_key("type_info") && arrays.contains_key("string_literal") {
                self.usage_shift = shift;
                self.draft.usage_arrays = arrays;
                let keys: Vec<String> = self.draft.usage_arrays.keys().cloned().collect();
                self.d.put(
                    "usage_arrays",
                    keys.len() as u64,
                    format!("per-kind destination arrays from each switch case: {keys:?}"),
                );
                return Ok(true);
            }
        }
        self.d.fail(
            "usage_arrays",
            "found only the kinds that do not include type_info + string_literal".into(),
        );
        Ok(false)
    }

    fn usages(&mut self) -> Result<bool, String> {
        let Some(fn_rva) = self.metadata_initializer() else {
            self.d.fail(
                "tables.usages",
                "no function is called with an index from generated code".into(),
            );
            return Ok(false);
        };
        let cases = self.switch_cases(fn_rva)?;
        if cases.is_empty() {
            self.d
                .fail("tables.usages", format!("no usage-kind switch in {fn_rva:#x}"));
            return Ok(false);
        }
        self.usage_cases = cases.clone();
        let mut by: BTreeMap<i64, Vec<ObsRef>> = BTreeMap::new();
        for (_k, case, st) in &cases {
            for o in observe(st, *case) {
                if o.load.base == "HDR" && o.load.index.is_some() && o.load.stride == 8 {
                    by.entry(o.load.slot).or_default().push(o);
                }
            }
        }
        if std::env::var_os("SG_DEBUG").is_some() {
            eprintln!(
                "[dbg] usages: fn={fn_rva:#x} cases={} groups={:?}",
                cases.len(),
                by.iter().map(|(s, g)| (*s, g.len())).collect::<Vec<_>>()
            );
        }
        for (slot, group) in by {
            let mut lists: Option<(ObsRef, Expr)> = None;
            for o in &group {
                let Some(index) = o.load.index.as_ref() else {
                    continue;
                };
                let inner: Vec<Expr> = exprs::leaves_of(index)
                    .into_iter()
                    .filter(|x| matches!(x, Expr::Ld { .. }) && exprs::parse_table_load(x).is_some())
                    .collect();
                if inner.len() == 1 {
                    if let Some(t) = exprs::parse_table_load(&inner[0]) {
                        if t.stride == 4 {
                            lists = Some((o.clone(), inner[0].clone()));
                            break;
                        }
                    }
                }
            }
            let Some(lists) = lists else { continue };
            let mut cols: BTreeMap<u64, Vec<(Vec<Row>, Option<Vec<Row>>)>> = BTreeMap::new();
            for (o, rule) in self.rules(&group, None)? {
                let Some(key) = rule.2.clone() else { continue };
                let mut steps: Vec<Row> = rule
                    .1
                    .iter()
                    .filter(|r| r.op != "sx" && r.op != "trunc")
                    .cloned()
                    .collect();
                while matches!(
                    steps.last().map(|r| r.op.as_str()),
                    Some("and") | Some("shl") | Some("mul") | Some("shr")
                ) {
                    steps.pop();
                }
                let mut variants: Vec<Vec<Row>> = vec![steps.clone()];
                if let Some(cut) = steps.iter().position(|r| r.op == "and") {
                    if steps[cut..]
                        .iter()
                        .all(|r| r.op == "xor" || r.op == "or" || r.op == "and")
                    {
                        variants.push(steps.iter().filter(|r| r.op != "and").cloned().collect());
                    }
                }
                let entry = cols.entry(o.load.column).or_default();
                for v in variants {
                    if !entry.iter().any(|(s, k)| *s == v && *k == Some(key.clone())) {
                        entry.push((v, Some(key.clone())));
                    }
                }
            }
            if cols.len() < 2 {
                if std::env::var_os("SG_DEBUG").is_some() {
                    eprintln!(
                        "[dbg] usages slot {slot:#x}: cols={:?}",
                        cols.iter().map(|(c, v)| (*c, v.len())).collect::<Vec<_>>()
                    );
                }
                continue;
            }
            let head = &group[0].load;
            let sig: Sig = ("HDR".into(), slot, head.header_steps.clone(), 8);
            if !self.usage_lists(&lists)? {
                return Ok(false);
            }
            for (src, dst) in [(0u64, 4u64), (4, 0)] {
                let s_list = cols.get(&src).cloned().unwrap_or_default();
                let d_list = cols.get(&dst).cloned().unwrap_or_default();
                for (ssteps, key) in &s_list {
                    for (dsteps, _) in &d_list {
                        let mut c = BTreeMap::new();
                        c.insert(
                            "source".to_string(),
                            ColumnSpec {
                                at: src,
                                width: None,
                                steps: spec_rows(ssteps, 32),
                                key: None,
                                nullable: false,
                            },
                        );
                        c.insert(
                            "destination".to_string(),
                            ColumnSpec {
                                at: dst,
                                width: None,
                                steps: spec_rows(dsteps, 32),
                                key: None,
                                nullable: false,
                            },
                        );
                        self.put_table("usages", &sig, key.clone(), c, None);
                        self.reload()?;
                        if std::env::var_os("SG_DEBUG").is_some() {
                            eprintln!(
                                "[dbg] usages hdr: {:?} key0={:?} src0={:?}",
                                self.draft.header.get("usages").map(|h| h.slot),
                                self.md.record_key("usages", 0),
                                self.md.column("usages", "source", 0, None)
                            );
                        }
                        let n = self.md.usage_count()?;
                        let mut srcs = Vec::new();
                        let mut dsts = Vec::new();
                        let step = (n / 2000).max(1);
                        let mut i = 0u32;
                        while i < n {
                            if let (Ok(Some(a)), Ok(Some(b))) = (
                                self.md.column("usages", "source", i, None),
                                self.md.column("usages", "destination", i, None),
                            ) {
                                srcs.push(a);
                                dsts.push(b);
                            }
                            i += step;
                        }
                        let mut kinds: HashSet<u32> = HashSet::new();
                        let mut sane = 0usize;
                        for (v, dv) in srcs.iter().zip(dsts.iter()) {
                            let kind = (v >> 29) as u32;
                            kinds.insert(kind);
                            if (1..=7).contains(&kind) && (v & 0x1FFF_FFFF) < (1 << 24) && *dv < (1 << 24) {
                                sane += 1;
                            }
                        }
                        if std::env::var_os("SG_DEBUG").is_some() {
                            eprintln!(
                                "[dbg] usages slot {slot:#x}: n={n} sampled={} sane={sane} kinds={:?} first={:?}",
                                srcs.len(),
                                kinds,
                                srcs.iter().take(3).collect::<Vec<_>>()
                            );
                        }
                        if !srcs.is_empty() && sane as f64 >= 0.99 * srcs.len() as f64 && kinds.len() >= 3 {
                            self.d.put(
                                "tables.usages",
                                sig.1 as u64,
                                format!("sources decode to usage kinds over {n} records"),
                            );
                            let taken = std::mem::take(&mut self.usage_cases);
                            let res = self.usage_arrays(&taken);
                            self.usage_cases = taken;
                            return res;
                        }
                        self.drop_tables(&["usages"]);
                    }
                }
            }
        }
        self.d.fail(
            "tables.usages",
            "no keyed 8-byte table behind the usage-kind switch".into(),
        );
        Ok(false)
    }

    fn literals(&mut self) -> Result<bool, String> {
        let shift = self.usage_shift;
        let case = self
            .usage_cases
            .iter()
            .find(|(k, _, _)| usage_kind(k + shift) == Some("string_literal"))
            .cloned();
        let Some((k, rva, st)) = case else {
            self.d.fail("literals", "no string-literal case".into());
            return Ok(false);
        };
        let taken: Vec<u64> = self.draft.header.values().map(|h| h.slot).collect();
        for ev in &st.events {
            if ev.kind != "call" {
                continue;
            }
            let Some(Expr::Const(target)) = ev.target.as_ref() else {
                continue;
            };
            let mut one = State::default();
            one.events.push(ev.clone());
            for o in observe(&one, rva) {
                let t = &o.load;
                if t.base != "HDR" || t.stride != 4 || t.slot < 0 || t.index.is_none() {
                    continue;
                }
                if taken.contains(&(t.slot as u64)) {
                    continue;
                }
                let Some((_top, steps, key)) = self.column_rule(&o)? else {
                    continue;
                };
                let Some(key) = key else { continue };
                let sig: Sig = ("HDR".into(), t.slot, t.header_steps.clone(), 4);
                let mut c = BTreeMap::new();
                c.insert(
                    "position".to_string(),
                    ColumnSpec {
                        at: t.column,
                        width: None,
                        steps: spec_rows(&steps, 32),
                        key: None,
                        nullable: false,
                    },
                );
                self.put_table("literals", &sig, Some(key), c, None);
                let data: Vec<(u64, Vec<HStep>)> = exprs::header_exprs(&[(rva, one.clone())])
                    .into_iter()
                    .filter(|(s, _)| !taken.contains(s) && *s != t.slot as u64)
                    .collect();
                let mut m = self.machine()?;
                let cipher = self.stream_cipher(&mut m, *target as u32, "rcx").ok().flatten();
                let Some((key_rows, step, _)) = cipher else {
                    self.drop_tables(&["literals"]);
                    continue;
                };
                if data.is_empty() {
                    self.drop_tables(&["literals"]);
                    continue;
                }
                for (dslot, dsteps) in &data {
                    self.header_entry("literal_data", *dslot, dsteps);
                }
                let mut lit = LiteralsSpec {
                    data: "literal_data".into(),
                    key: key_rows,
                    step,
                };
                self.draft.literals = Some(lit.clone());
                self.reload()?;
                let us = self.md.usages()?;
                let cnt_lit = us.get(&5).map(|m| m.len()).unwrap_or(0);
                let cnt_case = us.get(&k).map(|m| m.len()).unwrap_or(0);
                if cnt_lit > 0 && cnt_lit == cnt_case {
                    self.d.put(
                        "literals",
                        (t.slot as u64) << 32 | data[0].0,
                        format!("{cnt_lit} literals, one per literal usage slot"),
                    );
                    return Ok(true);
                }
                lit.key.clear();
                self.drop_tables(&["literals", "literal_data"]);
            }
        }
        self.d
            .fail("literals", "literal table, data or cipher not recognised".into());
        Ok(false)
    }
}

// ---------------------------------------------------------------- 顶层

impl Builder {
    /// 依次跑九个阶段；与前缀阶段（strings/images/types）失败即停。
    pub fn run(&mut self) -> Vec<String> {
        let mut log: Vec<String> = Vec::new();
        let mut stages: Vec<(&'static str, u8)> = vec![
            ("strings", 0),
            ("images", 1),
            ("types", 2),
            ("members", 3),
            ("generic_classes", 4),
            ("field_defaults", 5),
            ("field_tokens", 6),
            ("usages", 7),
            ("literals", 8),
        ];
        for (name, idx) in stages.drain(..) {
            let res = match idx {
                0 => self.strings(),
                1 => self.images(),
                2 => self.types(),
                3 => self.members(),
                4 => self.generic_classes(),
                5 => self.field_defaults(),
                6 => self.field_tokens(),
                7 => self.usages(),
                _ => self.literals(),
            };
            let ok = match res {
                Ok(v) => v,
                Err(e) => {
                    self.d.fail(name, format!("raised {e}"));
                    false
                }
            };
            log.push(format!("  {} {name}", if ok { "ok  " } else { "FAIL" }));
            if !ok && idx <= 2 {
                break;
            }
        }
        self.log = log.clone();
        log
    }
}

pub struct Outcome {
    pub draft: Draft,
    pub found: BTreeMap<String, Found>,
    pub failures: BTreeMap<String, String>,
    pub log: Vec<String>,
}

pub fn derive(exe_path: &Path, global: &Path, startup: &Path) -> Result<Outcome, String> {
    let exe = Binary::load(exe_path)?;
    let mut d = Derivation::default();
    let draft0 = Draft::new(exe.version(), &d);
    let Some(mhy) = find_mhy(&exe, &mut d) else {
        return Ok(Outcome {
            draft: Draft::new(exe.version(), &d),
            found: d.found,
            failures: d.failures,
            log: Vec::new(),
        });
    };
    let group = find_stubs(&exe, &mut d, mhy);
    assign_registrations(&exe, &mut d, &group);
    let globals =
        |d: &Derivation| -> HashMap<u64, String> { d.globals.iter().map(|(k, v)| (*k as u64, v.clone())).collect() };
    let mut m0 = Machine::new(&exe)?;
    m0.symbolic_zero = true;
    m0.globals = globals(&d);
    runtime_init(&exe, &mut d, &m0);
    let Some(ri) = d.runtime_init else {
        return Ok(Outcome {
            draft: Draft::new(exe.version(), &d),
            found: d.found,
            failures: d.failures,
            log: Vec::new(),
        });
    };
    let mut m = Machine::new(&exe)?;
    m.symbolic_zero = true;
    m.globals = globals(&d);
    let obs = collect(&exe, &d, &m);
    let begin = exe.funcs().ok().and_then(|f| f.of(ri)).unwrap_or(ri);
    let init_states = sample_function(&exe, &d, &m, begin);
    let draft = Draft::new(exe.version(), &d);
    let _ = draft0;
    let g = std::fs::read(global).map_err(|e| format!("读 {} 失败: {e}", global.display()))?;
    let s = std::fs::read(startup).map_err(|e| format!("读 {} 失败: {e}", startup.display()))?;
    let md = Metadata::from_parts(exe, g, s, Keys::from_data(draft.to_json(), None))?;
    let mut b = Builder::new(md, d, obs, draft, init_states);
    let log = b.run();
    Ok(Outcome {
        draft: b.draft.clone(),
        found: b.d.found.clone(),
        failures: b.d.failures.clone(),
        log,
    })
}

/// 把 keys 草稿写成 JSON 文本。
pub fn draft_json(out: &Outcome) -> String {
    json_to_string(&out.draft.to_json())
}

// @@PART5@@
