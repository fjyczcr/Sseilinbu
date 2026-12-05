//! 轻量符号执行：把一小段 x86-64 反汇编成表达式树（对应原型的 x86sym.py）。
//!
//! 目的不是通用模拟器，而是从游戏的注册/初始化函数里推出“某个全局表基址 =
//! 某个常量 / 某个结构字段 + 常量”这类规则，供 key 派生使用。

use crate::binary::Binary;
use crate::disasm::{Disassembler, Insn};
use crate::opstr::{family, parse_operands, Mem, Op, Reg};
use std::collections::HashMap;

pub const M64: u64 = u64::MAX;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Expr {
    Unknown,
    Const(u64),
    Sym(String),
    Op {
        name: String,
        a: Box<Expr>,
        b: Option<Box<Expr>>,
        w: u8,
    },
    Ld {
        size: u8,
        addr: Box<Expr>,
    },
    Tr {
        e: Box<Expr>,
        w: u8,
    },
    Sx {
        e: Box<Expr>,
        frm: u8,
    },
}

impl Expr {
    pub fn is_const(&self) -> bool {
        matches!(self, Expr::Const(_))
    }
    pub fn as_const(&self) -> Option<u64> {
        match self {
            Expr::Const(v) => Some(*v),
            _ => None,
        }
    }
}

pub fn const_expr(v: u64) -> Expr {
    Expr::Const(v & M64)
}

pub fn sym(name: impl Into<String>) -> Expr {
    Expr::Sym(name.into())
}

pub fn mask(w: u8) -> u64 {
    if w >= 64 {
        M64
    } else {
        (1u64 << w) - 1
    }
}

pub fn trunc(e: &Expr, w: u8) -> Expr {
    if w >= 64 || matches!(e, Expr::Unknown) {
        return e.clone();
    }
    match e {
        Expr::Const(v) => const_expr(v & mask(w)),
        Expr::Op { w: ow, .. } if *ow <= w => e.clone(),
        Expr::Ld { size, .. } if size * 8 <= w => e.clone(),
        Expr::Tr { w: tw, .. } if *tw <= w => e.clone(),
        _ => Expr::Tr {
            e: Box::new(e.clone()),
            w,
        },
    }
}

pub fn sext(e: &Expr, frm: u8) -> Expr {
    if let Expr::Const(v) = e {
        let m = mask(frm);
        let v = v & m;
        let sign = 1u64 << (frm - 1);
        return const_expr(if v & sign != 0 { v.wrapping_sub(1u64 << frm) } else { v });
    }
    Expr::Sx {
        e: Box::new(e.clone()),
        frm,
    }
}

fn fold(name: &str, x: u64, y: u64, w: u8) -> Option<u64> {
    let m = mask(w);
    let v = match name {
        "add" => x.wrapping_add(y),
        "sub" => x.wrapping_sub(y),
        "xor" => x ^ y,
        "and" => x & y,
        "or" => x | y,
        "mul" => x.wrapping_mul(y),
        "shl" => x.wrapping_shl((y & 63) as u32),
        "shr" => x.wrapping_shr((y & 63) as u32),
        "sar" => {
            let sx: i64 = if w >= 64 {
                (x as i64) >> (y & 63)
            } else {
                let v = x & mask(w);
                let sv = if v & (1 << (w - 1)) != 0 {
                    (v as i64) - (1i64 << w)
                } else {
                    v as i64
                };
                sv >> (y & 63)
            };
            sx as u64
        }
        "not" => !x,
        "neg" => x.wrapping_neg(),
        _ => return None,
    };
    Some(v & m)
}

pub fn op(name: &str, a: Expr, b: Option<Expr>, w: u8) -> Expr {
    if matches!(a, Expr::Unknown) || matches!(&b, Some(Expr::Unknown)) {
        return Expr::Unknown;
    }
    if let Expr::Const(x) = a {
        match &b {
            None => {
                if matches!(name, "not" | "neg") {
                    if let Some(v) = fold(name, x, 0, w) {
                        return const_expr(v);
                    }
                }
            }
            Some(Expr::Const(y)) => {
                if let Some(v) = fold(name, x & mask(w), *y & mask(w), w) {
                    return const_expr(v);
                }
            }
            _ => {}
        }
    }
    if matches!(name, "add" | "xor" | "or" | "sub" | "shl" | "shr" | "sar") {
        if let Some(Expr::Const(y)) = &b {
            if (y & mask(w)) == 0 {
                return trunc(&a, w);
            }
        }
    }
    if name == "mul" {
        if let Some(Expr::Const(y)) = &b {
            if (y & mask(w)) == 1 {
                return trunc(&a, w);
            }
        }
    }
    Expr::Op {
        name: name.to_string(),
        a: Box::new(a),
        b: b.map(Box::new),
        w,
    }
}

#[derive(Debug, Clone)]
pub struct Event {
    pub kind: &'static str,
    pub rva: u32,
    pub size: u8,
    pub address: Option<Expr>,
    /// 事件的主值。`op` 事件里是左操作数（与原型的 `value=(lhs, rhs)` 对齐）。
    pub value: Option<Expr>,
    /// `op` 事件的右操作数。
    pub value2: Option<Expr>,
    pub target: Option<Expr>,
    pub args: HashMap<String, Expr>,
}

#[derive(Default, Clone)]
pub struct State {
    pub regs: HashMap<Reg, Expr>,
    pub mem: HashMap<(Expr, u8), Expr>,
    pub events: Vec<Event>,
}

fn reg_width(name: &str) -> u8 {
    let b = name.as_bytes();
    if b.len() >= 2 && b[0] == b'r' && b[1].is_ascii_digit() {
        return match name.chars().last().unwrap() {
            'b' => 1,
            'w' => 2,
            'd' => 4,
            _ => 8,
        };
    }
    match name {
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl" | "spl" => 1,
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => 2,
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "eip" => 4,
        _ => 8,
    }
}

impl State {
    fn reg_base(&self, r: Reg) -> Expr {
        self.regs.get(&r).cloned().unwrap_or_else(|| sym(r.name()))
    }

    pub fn get(&self, name: &str) -> Expr {
        let r = family(name);
        if r == Reg::Other || matches!(name, "ah" | "bh" | "ch" | "dh") {
            return Expr::Unknown;
        }
        trunc(&self.reg_base(r), reg_width(name) * 8)
    }

    pub fn set(&mut self, name: &str, v: Expr) {
        let r = family(name);
        if r == Reg::Other {
            return;
        }
        self.set_reg(r, reg_width(name), v);
    }

    /// 按「写的宽度」更新寄存器，语义与原型一致：32 位写零扩展，16/8 位写整寄存器变 UNK。
    pub fn set_reg(&mut self, r: Reg, width: u8, v: Expr) {
        match width {
            8 => {
                self.regs.insert(r, v);
            }
            4 => {
                self.regs.insert(
                    r,
                    if matches!(v, Expr::Unknown) {
                        Expr::Unknown
                    } else {
                        trunc(&v, 32)
                    },
                );
            }
            _ => {
                self.regs.insert(r, Expr::Unknown);
            }
        }
    }
}

fn noflow(mn: &str) -> bool {
    matches!(
        mn,
        "clc"
            | "stc"
            | "cmc"
            | "nop"
            | "cmp"
            | "test"
            | "bt"
            | "lahf"
            | "sahf"
            | "cld"
            | "std"
            | "int3"
            | "push"
            | "endbr64"
    )
}

fn address_of(st: &State, ins: &Insn, m: &Mem, base: u64) -> Expr {
    if m.base == Some(Reg::Rip) {
        // 与原型的模型一致：表达式里的地址都是 RVA，不是绝对 VA。
        let rva = ins.address.wrapping_sub(base).wrapping_add(ins.size as u64);
        return const_expr(rva.wrapping_add(m.disp as u64));
    }
    let mut e = match m.base {
        None => const_expr(0),
        Some(b) => st.get(b.name()),
    };
    if let Some(ix) = m.index {
        let scaled = op("mul", st.get(ix.name()), Some(const_expr(m.scale as u64)), 64);
        e = op("add", e, Some(scaled), 64);
    }
    if m.disp != 0 {
        e = op("add", e, Some(const_expr(m.disp as u64)), 64);
    }
    e
}

fn load_op(st: &State, ins: &Insn, mach: &Machine, m: &Mem) -> Expr {
    let addr = address_of(st, ins, m, mach.exe.base);
    if let Some(v) = st.mem.get(&(addr.clone(), m.size.max(1))) {
        return v.clone();
    }
    if let Expr::Const(v) = addr {
        if let Some(name) = mach.globals.get(&v) {
            return sym(name.clone());
        }
    }
    Expr::Ld {
        size: m.size.max(1),
        addr: Box::new(addr),
    }
}

pub fn read_op(st: &State, ins: &Insn, mach: &Machine, o: &Op) -> Expr {
    match o {
        Op::Reg(r, w) => trunc(&st.reg_base(*r), w * 8),
        Op::Imm(v) => const_expr(*v as u64),
        Op::Mem(m) => load_op(st, ins, mach, m),
    }
}

pub struct Machine<'a> {
    pub exe: &'a Binary,
    pub dis: Disassembler,
    pub symbolic_zero: bool,
    pub trace: bool,
    pub globals: HashMap<u64, String>,
}

impl<'a> Machine<'a> {
    pub fn new(exe: &'a Binary) -> Result<Self, String> {
        Ok(Machine {
            exe,
            dis: Disassembler::new()?,
            symbolic_zero: false,
            trace: false,
            globals: HashMap::new(),
        })
    }

    fn decode(&self, rva: u32) -> Result<Option<Insn>, String> {
        let bytes = self.exe.read(rva, 16)?;
        let ins = self.dis.disasm(bytes, self.exe.base + rva as u64, 1)?;
        Ok(ins.into_iter().next())
    }

    pub fn run(
        &self,
        start: u32,
        regs: HashMap<String, Expr>,
        steps: usize,
        take: &HashMap<u32, bool>,
        policy: Option<u64>,
    ) -> Result<State, String> {
        let mut st = State::default();
        for (k, v) in regs {
            st.set(&k, v);
        }
        self.resume(st, start, steps, take, policy)
    }

    /// 从给定状态继续执行（对应原型 `run(..., regs=..., mem=...)` 的用法）。
    pub fn resume(
        &self,
        mut st: State,
        start: u32,
        steps: usize,
        take: &HashMap<u32, bool>,
        policy: Option<u64>,
    ) -> Result<State, String> {
        let mut rva = start;
        let mut n = 0usize;
        let mut branches = 0u32;
        while n < steps {
            let Some(ins) = self.decode(rva)? else {
                st.events.push(Event {
                    kind: "end",
                    rva,
                    size: 0,
                    address: None,
                    value: None,
                    target: None,
                    value2: None,
                    args: HashMap::new(),
                });
                break;
            };
            n += 1;
            let ops = parse_operands(&ins.mnemonic, &ins.op_str);
            let nxt = rva + ins.size as u32;
            match ins.mnemonic.as_str() {
                "jmp" => {
                    if let Some(Op::Imm(t)) = ops.first() {
                        rva = (*t as u64).wrapping_sub(self.exe.base) as u32;
                        continue;
                    }
                    let target = ops.first().map(|o| read_op(&st, &ins, self, o));
                    st.events.push(Event {
                        kind: "jmp",
                        rva,
                        size: 0,
                        address: None,
                        value: None,
                        target,
                        value2: None,
                        args: HashMap::new(),
                    });
                    break;
                }
                mn if mn.starts_with('j') || mn == "loop" || mn == "jrcxz" => {
                    let target = match ops.first() {
                        Some(Op::Imm(v)) => Some((*v as u64).wrapping_sub(self.exe.base) as u32),
                        _ => None,
                    };
                    let mut decided = take.get(&rva).copied();
                    if decided.is_none() {
                        if let Some(p) = policy {
                            if branches < 16 {
                                decided = Some(((p >> branches) & 1) != 0);
                            }
                        }
                    }
                    branches += 1;
                    rva = match (decided, target) {
                        (Some(true), Some(t)) if t > rva => t,
                        _ => nxt,
                    };
                    continue;
                }
                "ret" => {
                    st.events.push(Event {
                        kind: "ret",
                        rva,
                        size: 0,
                        address: None,
                        value: Some(st.get("rax")),
                        target: None,
                        value2: None,
                        args: HashMap::new(),
                    });
                    break;
                }
                "call" => {
                    // 与原型的栈探测特例一致：call 后紧跟 `sub rsp, rax` 时不当作调用，
                    // 而是按内联代码继续走（这是 MSVC 的 __chkstk 形态之一）。
                    if let Some(follow) = self.decode(nxt)? {
                        if follow.mnemonic == "sub" && follow.op_str == "rsp, rax" {
                            rva = nxt;
                            continue;
                        }
                    }
                    let target = match ops.first() {
                        Some(Op::Imm(v)) => const_expr((*v as u64).wrapping_sub(self.exe.base)),
                        Some(o) => read_op(&st, &ins, self, o),
                        None => Expr::Unknown,
                    };
                    let mut args = HashMap::new();
                    for r in ["rcx", "rdx", "r8", "r9"] {
                        args.insert(r.to_string(), st.get(r));
                    }
                    st.events.push(Event {
                        kind: "call",
                        rva,
                        size: 0,
                        address: None,
                        value: None,
                        target: Some(target),
                        value2: None,
                        args,
                    });
                    for r in ["rcx", "rdx", "r8", "r9", "r10", "r11"] {
                        st.regs.insert(family(r), Expr::Unknown);
                    }
                    st.regs.insert(Reg::Rax, sym(format!("ret_{rva:x}")));
                    rva = nxt;
                    continue;
                }
                _ => {}
            }
            if noflow(&ins.mnemonic) {
                if self.trace && ins.mnemonic == "cmp" && ops.len() == 2 {
                    let lhs = read_op(&st, &ins, self, &ops[0]);
                    let rhs = read_op(&st, &ins, self, &ops[1]);
                    st.events.push(Event {
                        kind: "op",
                        rva,
                        size: op_width(&ops[0]).max(1) * 8,
                        address: None,
                        value: Some(lhs),
                        target: Some(Expr::Sym("cmp".into())),
                        value2: Some(rhs),
                        args: HashMap::new(),
                    });
                }
                rva = nxt;
                continue;
            }
            if ins.mnemonic == "pop" {
                if let Some(o) = ops.first() {
                    put_op(&mut st, &ins, o, Expr::Unknown, self, rva);
                }
                rva = nxt;
                continue;
            }
            let w = ops.first().map(|o| op_width(o).max(1) * 8).unwrap_or(64);
            // 原型：`if self.trace and mn in ("xor","add","sub","imul") and len(ops)==2`
            // 在语义执行之前记录一条 op 事件（stream_cipher 依赖它找解密循环）。
            if self.trace && matches!(ins.mnemonic.as_str(), "xor" | "add" | "sub" | "imul") && ops.len() == 2 {
                let lhs = read_op(&st, &ins, self, &ops[0]);
                let rhs = read_op(&st, &ins, self, &ops[1]);
                st.events.push(Event {
                    kind: "op",
                    rva,
                    size: w,
                    address: None,
                    value: Some(lhs),
                    value2: Some(rhs),
                    target: Some(Expr::Sym(ins.mnemonic.clone())),
                    args: HashMap::new(),
                });
            }
            match ins.mnemonic.as_str() {
                "mov" => {
                    if ops.len() >= 2 {
                        let v = read_op(&st, &ins, self, &ops[1]);
                        put_op(&mut st, &ins, &ops[0], trunc(&v, w), self, rva);
                    }
                }
                "movabs" => {
                    if ops.len() >= 2 {
                        let v = read_op(&st, &ins, self, &ops[1]);
                        put_op(&mut st, &ins, &ops[0], v, self, rva);
                    }
                }
                "movzx" => {
                    if ops.len() >= 2 {
                        let v = read_op(&st, &ins, self, &ops[1]);
                        let src = op_width(&ops[1]).max(1) * 8;
                        put_op(&mut st, &ins, &ops[0], trunc(&v, src), self, rva);
                    }
                }
                "movsx" | "movsxd" => {
                    if ops.len() >= 2 {
                        let v = read_op(&st, &ins, self, &ops[1]);
                        let src = op_width(&ops[1]).max(1) * 8;
                        put_op(&mut st, &ins, &ops[0], trunc(&sext(&v, src), w), self, rva);
                    }
                }
                "cdqe" => {
                    let eax = st.get("eax");
                    st.set("rax", sext(&eax, 32));
                }
                "lea" => {
                    if ops.len() >= 2 {
                        if let Op::Mem(m) = &ops[1] {
                            let a = address_of(&st, &ins, m, self.exe.base);
                            put_op(&mut st, &ins, &ops[0], trunc(&a, w), self, rva);
                        }
                    }
                }
                "add" | "sub" | "xor" | "and" | "or" => {
                    if ops.len() >= 2 {
                        if ins.mnemonic == "xor" && same_reg(&ops[0], &ops[1]) {
                            let v = if self.symbolic_zero {
                                sym(format!("zero_{rva:x}"))
                            } else {
                                const_expr(0)
                            };
                            put_op(&mut st, &ins, &ops[0], v, self, rva);
                        } else {
                            let lhs = read_op(&st, &ins, self, &ops[0]);
                            let rhs = match &ops[1] {
                                Op::Imm(v) => const_expr(*v as u64),
                                o => trunc(&read_op(&st, &ins, self, o), w),
                            };
                            put_op(&mut st, &ins, &ops[0], op(&ins.mnemonic, lhs, Some(rhs), w), self, rva);
                        }
                    }
                }
                "imul" => {
                    if ops.len() == 3 {
                        let x = read_op(&st, &ins, self, &ops[1]);
                        let y = match &ops[2] {
                            Op::Imm(v) => const_expr(*v as u64),
                            o => read_op(&st, &ins, self, o),
                        };
                        put_op(&mut st, &ins, &ops[0], op("mul", x, Some(y), w), self, rva);
                    } else if ops.len() == 2 {
                        let x = read_op(&st, &ins, self, &ops[0]);
                        let y = read_op(&st, &ins, self, &ops[1]);
                        put_op(&mut st, &ins, &ops[0], op("mul", x, Some(y), w), self, rva);
                    } else {
                        st.set("rax", Expr::Unknown);
                        st.set("rdx", Expr::Unknown);
                    }
                }
                "mul" => {
                    let a = st.get("rax");
                    let b = match ops.first() {
                        Some(o) => read_op(&st, &ins, self, o),
                        None => Expr::Unknown,
                    };
                    st.set(
                        "rdx",
                        Expr::Op {
                            name: "mulhi".into(),
                            a: Box::new(a.clone()),
                            b: Some(Box::new(b.clone())),
                            w: 64,
                        },
                    );
                    st.set("rax", op("mul", a, Some(b), 64));
                }
                "shl" | "sal" | "shr" | "sar" => {
                    let cnt = if ops.len() > 1 {
                        read_op(&st, &ins, self, &ops[1])
                    } else {
                        const_expr(1)
                    };
                    let name = if ins.mnemonic == "sal" { "shl" } else { &ins.mnemonic };
                    let lhs = read_op(&st, &ins, self, &ops[0]);
                    put_op(&mut st, &ins, &ops[0], op(name, lhs, Some(cnt), w), self, rva);
                }
                "rol" | "ror" => {
                    let lhs = read_op(&st, &ins, self, &ops[0]);
                    let cnt = read_op(&st, &ins, self, &ops[1]);
                    let v = Expr::Op {
                        name: ins.mnemonic.clone(),
                        a: Box::new(lhs),
                        b: Some(Box::new(cnt)),
                        w,
                    };
                    put_op(&mut st, &ins, &ops[0], v, self, rva);
                }
                "not" | "neg" => {
                    let lhs = read_op(&st, &ins, self, &ops[0]);
                    put_op(&mut st, &ins, &ops[0], op(&ins.mnemonic, lhs, None, w), self, rva);
                }
                "inc" | "dec" => {
                    let lhs = read_op(&st, &ins, self, &ops[0]);
                    let name = if ins.mnemonic == "inc" { "add" } else { "sub" };
                    put_op(&mut st, &ins, &ops[0], op(name, lhs, Some(const_expr(1)), w), self, rva);
                }
                "xchg" => {
                    if ops.len() >= 2 {
                        let a = read_op(&st, &ins, self, &ops[0]);
                        let b = read_op(&st, &ins, self, &ops[1]);
                        put_op(&mut st, &ins, &ops[0], b, self, rva);
                        put_op(&mut st, &ins, &ops[1], a, self, rva);
                    }
                }
                _ => {
                    if let Some(o) = ops.first() {
                        if matches!(o, Op::Reg(..) | Op::Mem(_)) {
                            put_op(&mut st, &ins, o, Expr::Unknown, self, rva);
                        }
                    }
                }
            }
            rva = nxt;
        }
        Ok(st)
    }
}

fn same_reg(a: &Op, b: &Op) -> bool {
    match (a, b) {
        (Op::Reg(x, _), Op::Reg(y, _)) => x == y,
        _ => false,
    }
}

fn op_width(o: &Op) -> u8 {
    match o {
        Op::Reg(_, w) => *w,
        Op::Mem(m) => m.size,
        Op::Imm(_) => 4,
    }
}

fn put_op(st: &mut State, ins: &Insn, o: &Op, v: Expr, mach: &Machine, rva: u32) {
    match o {
        Op::Reg(r, w) => st.set_reg(*r, *w, v),
        Op::Mem(mem) => {
            let a = address_of(st, ins, mem, mach.exe.base);
            let size = mem.size.max(1);
            st.mem.insert((a.clone(), size), v.clone());
            st.events.push(Event {
                kind: "store",
                rva,
                size,
                address: Some(a),
                value: Some(v),
                target: None,
                value2: None,
                args: HashMap::new(),
            });
        }
        Op::Imm(_) => {}
    }
}

pub fn walk(e: &Expr) -> Vec<Expr> {
    let mut out = Vec::new();
    fn go(e: &Expr, out: &mut Vec<Expr>) {
        out.push(e.clone());
        match e {
            Expr::Op { a, b, .. } => {
                go(a, out);
                if let Some(b) = b {
                    go(b, out);
                }
            }
            Expr::Ld { addr, .. } => go(addr, out),
            Expr::Tr { e, .. } | Expr::Sx { e, .. } => go(e, out),
            _ => {}
        }
    }
    go(e, &mut out);
    out
}

pub fn render(e: &Expr) -> String {
    match e {
        Expr::Unknown => "?".into(),
        Expr::Const(v) => format!("{v:#x}"),
        Expr::Sym(s) => s.clone(),
        Expr::Ld { size, addr } => format!("u{}[{}]", size * 8, render(addr)),
        Expr::Sx { e, frm } => format!("sx{frm}({})", render(e)),
        Expr::Tr { e, w } => format!("t{w}({})", render(e)),
        Expr::Op { name, a, b, w } => {
            let sign = match name.as_str() {
                "add" => "+",
                "sub" => "-",
                "xor" => "^",
                "and" => "&",
                "or" => "|",
                "mul" => "*",
                "shl" => "<<",
                "shr" => ">>",
                "sar" => ">>>",
                "mulhi" => "*hi",
                other => other,
            };
            let ww = if *w == 64 { String::new() } else { format!("/{w}") };
            if matches!(name.as_str(), "not" | "neg" | "rol" | "ror") {
                let rhs = b.as_ref().map(|b| format!(", {}", render(b))).unwrap_or_default();
                return format!("{}{}({}{})", name, ww, render(a), rhs);
            }
            format!(
                "({} {}{} {})",
                render(a),
                sign,
                ww,
                b.as_ref().map(|b| render(b)).unwrap_or_else(|| "?".into())
            )
        }
    }
}

#[derive(Debug)]
pub struct NotAChain(pub String);

#[derive(Debug, Clone)]
pub enum StepArg {
    Const(u64),
    Key,
}

#[derive(Debug, Clone)]
pub struct Step {
    pub name: String,
    pub arg: StepArg,
    pub w: u8,
}

pub fn contains<F: Fn(&Expr) -> bool>(e: &Expr, pred: F) -> bool {
    walk(e).iter().any(pred)
}

/// 把一个表达式线性化成「从变量出发的若干步运算」，同 ops 里的 key 记录下来。
pub fn linearize<F: Fn(&Expr) -> bool>(e: &Expr, is_var: &F) -> Result<(Vec<Step>, Vec<Expr>), NotAChain> {
    fn lin<F: Fn(&Expr) -> bool>(x: &Expr, is_var: &F, keys: &mut Vec<Expr>) -> Result<Vec<Step>, NotAChain> {
        if is_var(x) {
            return Ok(Vec::new());
        }
        match x {
            Expr::Unknown => Err(NotAChain("unknown value on the path".into())),
            Expr::Tr { e, w } => {
                let mut steps = lin(e, is_var, keys)?;
                steps.push(Step {
                    name: "trunc".into(),
                    arg: StepArg::Const(0),
                    w: *w,
                });
                Ok(steps)
            }
            Expr::Sx { e, frm } => {
                let mut steps = lin(e, is_var, keys)?;
                steps.push(Step {
                    name: "sx".into(),
                    arg: StepArg::Const(*frm as u64),
                    w: 64,
                });
                Ok(steps)
            }
            Expr::Op { name, a, b, w } => {
                if name == "not" {
                    let mut steps = lin(a, is_var, keys)?;
                    steps.push(Step {
                        name: "xor".into(),
                        arg: StepArg::Const(mask(*w)),
                        w: *w,
                    });
                    return Ok(steps);
                }
                let Some(b) = b else {
                    return Err(NotAChain(format!("unary {name}")));
                };
                let va = contains(a, is_var);
                let vb = contains(b, is_var);
                if va && vb {
                    return Err(NotAChain(format!("variable on both sides of {name}")));
                }
                if !va && !vb {
                    return Err(NotAChain(format!("no variable under {}", render(x))));
                }
                let (inner, other) = if va { (a, b) } else { (b, a) };
                if !va && name == "sub" {
                    if let Expr::Const(c) = **other {
                        let mut steps = lin(inner, is_var, keys)?;
                        steps.push(Step {
                            name: "mul".into(),
                            arg: StepArg::Const(mask(*w)),
                            w: *w,
                        });
                        steps.push(Step {
                            name: "add".into(),
                            arg: StepArg::Const(c & mask(*w)),
                            w: *w,
                        });
                        return Ok(steps);
                    }
                }
                if !va && matches!(name.as_str(), "sub" | "shl" | "shr" | "sar" | "rol" | "ror") {
                    return Err(NotAChain(format!("variable on the right of {name}")));
                }
                if !matches!(
                    name.as_str(),
                    "add" | "sub" | "xor" | "and" | "or" | "mul" | "shl" | "shr" | "sar" | "rol" | "ror"
                ) {
                    return Err(NotAChain(format!("op {name}")));
                }
                let mut steps = lin(inner, is_var, keys)?;
                let arg = match &**other {
                    Expr::Const(c) => StepArg::Const(c & mask(*w)),
                    o => {
                        keys.push(o.clone());
                        StepArg::Key
                    }
                };
                steps.push(Step {
                    name: name.clone(),
                    arg,
                    w: *w,
                });
                Ok(steps)
            }
            _ => Err(NotAChain(format!("no variable under {}", render(x)))),
        }
    }
    let mut keys = Vec::new();
    let steps = lin(e, is_var, &mut keys)?;
    Ok((steps, keys))
}
