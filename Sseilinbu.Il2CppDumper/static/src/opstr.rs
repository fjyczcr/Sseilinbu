//! 把 capstone 的 Intel 语法操作数字符串解析成结构化操作数。
//!
//! 走文本而不是 cs_detail 结构，是为了避免绑死 capstone 内部结构体布局；
//! 目前用到的指令集（mov/lea/cmp/add/test/jcc/call/jmp）文本形式足够稳定。

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reg {
    Rax,
    Rbx,
    Rcx,
    Rdx,
    Rsi,
    Rdi,
    Rbp,
    Rsp,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    Rip,
    Other,
}

impl Reg {
    pub fn name(self) -> &'static str {
        match self {
            Reg::Rax => "rax",
            Reg::Rbx => "rbx",
            Reg::Rcx => "rcx",
            Reg::Rdx => "rdx",
            Reg::Rsi => "rsi",
            Reg::Rdi => "rdi",
            Reg::Rbp => "rbp",
            Reg::Rsp => "rsp",
            Reg::R8 => "r8",
            Reg::R9 => "r9",
            Reg::R10 => "r10",
            Reg::R11 => "r11",
            Reg::R12 => "r12",
            Reg::R13 => "r13",
            Reg::R14 => "r14",
            Reg::R15 => "r15",
            Reg::Rip => "rip",
            Reg::Other => "?",
        }
    }
}

/// 寄存器族：eax/ax/al -> rax；r8d -> r8。
pub fn family(name: &str) -> Reg {
    match name {
        "rax" | "eax" | "ax" | "al" | "ah" => Reg::Rax,
        "rbx" | "ebx" | "bx" | "bl" | "bh" => Reg::Rbx,
        "rcx" | "ecx" | "cx" | "cl" | "ch" => Reg::Rcx,
        "rdx" | "edx" | "dx" | "dl" | "dh" => Reg::Rdx,
        "rsi" | "esi" | "si" | "sil" => Reg::Rsi,
        "rdi" | "edi" | "di" | "dil" => Reg::Rdi,
        "rbp" | "ebp" | "bp" | "bpl" => Reg::Rbp,
        "rsp" | "esp" | "sp" | "spl" => Reg::Rsp,
        "rip" | "eip" => Reg::Rip,
        "r8" | "r8d" | "r8w" | "r8b" => Reg::R8,
        "r9" | "r9d" | "r9w" | "r9b" => Reg::R9,
        "r10" | "r10d" | "r10w" | "r10b" => Reg::R10,
        "r11" | "r11d" | "r11w" | "r11b" => Reg::R11,
        "r12" | "r12d" | "r12w" | "r12b" => Reg::R12,
        "r13" | "r13d" | "r13w" | "r13b" => Reg::R13,
        "r14" | "r14d" | "r14w" | "r14b" => Reg::R14,
        "r15" | "r15d" | "r15w" | "r15b" => Reg::R15,
        _ => Reg::Other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mem {
    pub base: Option<Reg>,
    pub index: Option<Reg>,
    pub scale: u8,
    pub disp: i64,
    /// 1/2/4/8，未知为 0
    pub size: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// 寄存器及其操作数宽度（1/2/4/8/16/32）
    Reg(Reg, u8),
    Imm(i64),
    Mem(Mem),
}

impl Op {
    pub fn reg(&self) -> Option<Reg> {
        match self {
            Op::Reg(r, _) => Some(*r),
            _ => None,
        }
    }
    pub fn reg_size(&self) -> Option<u8> {
        match self {
            Op::Reg(_, n) => Some(*n),
            _ => None,
        }
    }
    pub fn imm(&self) -> Option<i64> {
        match self {
            Op::Imm(v) => Some(*v),
            _ => None,
        }
    }
    pub fn mem(&self) -> Option<&Mem> {
        match self {
            Op::Mem(m) => Some(m),
            _ => None,
        }
    }
}

fn parse_int(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        // 立即数按位模式解析：0xc2b2ae3d27d4eb4f 这类 > i64::MAX 的值也要接受。
        u64::from_str_radix(rest, 16).ok().map(|v| v as i64)
    } else if let Some(rest) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        u64::from_str_radix(rest, 16).ok().map(|v| (v as i64).wrapping_neg())
    } else if let Ok(v) = s.parse::<i64>() {
        Some(v)
    } else {
        s.parse::<u64>().ok().map(|v| v as i64)
    }
}

fn size_prefix(op: &str) -> (u8, usize) {
    for (p, n) in [
        ("byte ptr ", 1u8),
        ("word ptr ", 2),
        ("dword ptr ", 4),
        ("qword ptr ", 8),
        ("xmmword ptr ", 16),
        ("ymmword ptr ", 32),
        ("zmmword ptr ", 64),
        ("tbyte ptr ", 10),
        ("oword ptr ", 16),
    ] {
        if let Some(rest) = op.strip_prefix(p) {
            return (n, op.len() - rest.len());
        }
    }
    (0, 0)
}

fn parse_mem(body: &str, size: u8) -> Mem {
    let mut m = Mem {
        base: None,
        index: None,
        scale: 1,
        disp: 0,
        size,
    };
    // 统一成 " + " / " - " 分隔
    let mut parts: Vec<(i64, String)> = Vec::new();
    let mut sign = 1i64;
    let mut cur = String::new();
    let bytes: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == '+' {
            parts.push((sign, cur.trim().to_string()));
            cur.clear();
            sign = 1;
            i += 1;
            continue;
        }
        if c == '-' {
            parts.push((sign, cur.trim().to_string()));
            cur.clear();
            sign = -1;
            i += 1;
            continue;
        }
        cur.push(c);
        i += 1;
    }
    parts.push((sign, cur.trim().to_string()));
    for (sg, p) in parts {
        if p.is_empty() {
            continue;
        }
        if let Some((r, s)) = p.split_once('*') {
            let reg = family(r.trim());
            let n = parse_int(s).unwrap_or(1) as u8;
            m.index = Some(reg);
            m.scale = n.max(1);
        } else if let Some(v) = parse_int(&p) {
            m.disp += sg * v;
        } else {
            let reg = family(p.trim());
            // x86 允许 [base + index]（无 scale）；两个寄存器时第二个当 index。
            if m.base.is_none() {
                m.base = Some(reg);
            } else if m.index.is_none() {
                m.index = Some(reg);
            }
        }
    }
    m
}

fn reg_size(name: &str) -> u8 {
    let n = name.trim();
    if n.starts_with("xmm") {
        return 16;
    }
    if n.starts_with("ymm") {
        return 32;
    }
    if n.starts_with("zmm") {
        return 64;
    }
    let b = n.as_bytes();
    if b.len() >= 2 && b[0] == b'r' && b[1].is_ascii_digit() {
        return match n.chars().last().unwrap() {
            'b' => 1,
            'w' => 2,
            'd' => 4,
            _ => 8,
        };
    }
    match n {
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl" | "spl" => 1,
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => 2,
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "eip" => 4,
        _ => 8,
    }
}

pub fn parse_operand(op: &str) -> Op {
    let op = op.trim();
    let (size, skip) = size_prefix(op);
    let rest = &op[skip..];
    if rest.starts_with('[') && rest.ends_with(']') {
        return Op::Mem(parse_mem(&rest[1..rest.len() - 1], size));
    }
    if let Some(v) = parse_int(rest) {
        return Op::Imm(v);
    }
    Op::Reg(family(rest), reg_size(rest))
}

/// 按顶层逗号切分操作数（内存操作数内部没有逗号）。
pub fn parse_operands(_mnemonic: &str, op_str: &str) -> Vec<Op> {
    let s = op_str.trim();
    if s.is_empty() {
        return Vec::new();
    }
    s.split(", ").map(parse_operand).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_operands() {
        assert_eq!(parse_operand("eax"), Op::Reg(Reg::Rax, 4));
        assert_eq!(parse_operand("0x2da7b1"), Op::Imm(0x2da7b1));
        assert_eq!(
            parse_operand("dword ptr [rcx + 0x18]"),
            Op::Mem(Mem {
                base: Some(Reg::Rcx),
                index: None,
                scale: 1,
                disp: 0x18,
                size: 4
            })
        );
        assert_eq!(
            parse_operand("byte ptr [rcx + rdx + 0x20]"),
            Op::Mem(Mem {
                base: Some(Reg::Rcx),
                index: Some(Reg::Rdx),
                scale: 1,
                disp: 0x20,
                size: 1
            })
        );
        assert_eq!(
            parse_operand("dword ptr [rax + rcx*4]"),
            Op::Mem(Mem {
                base: Some(Reg::Rax),
                index: Some(Reg::Rcx),
                scale: 4,
                disp: 0,
                size: 4
            })
        );
        assert_eq!(
            parse_operand("qword ptr [rbp - 0x10]"),
            Op::Mem(Mem {
                base: Some(Reg::Rbp),
                index: None,
                scale: 1,
                disp: -0x10,
                size: 8
            })
        );
    }

    #[test]
    fn splits_two_operands() {
        let ops = parse_operands("mov", "dword ptr [rcx + 0x18], 0x2da7b1");
        assert_eq!(ops.len(), 2);
        assert!(matches!(ops[0], Op::Mem(_)));
        assert_eq!(ops[1], Op::Imm(0x2da7b1));
    }
}
