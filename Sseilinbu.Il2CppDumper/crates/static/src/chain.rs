//! keys 文件里的解码链：`["add", "0x1234", 32]`、`["xor", "k", 32]`。
//!
//! 语义与 Python 原型一致：每步按该步宽度截断；`mul` 用 u128 防止 64 位乘法溢出。

use crate::json::Json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Add,
    Sub,
    Xor,
    And,
    Or,
    Mul,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    SignExtend,
    Trunc,
}

impl Op {
    fn parse(s: &str) -> Result<Op, String> {
        Ok(match s {
            "add" => Op::Add,
            "sub" => Op::Sub,
            "xor" => Op::Xor,
            "and" => Op::And,
            "or" => Op::Or,
            "mul" => Op::Mul,
            "shl" => Op::Shl,
            "shr" => Op::Shr,
            "sar" => Op::Sar,
            "rol" => Op::Rol,
            "ror" => Op::Ror,
            "sx" => Op::SignExtend,
            "trunc" => Op::Trunc,
            other => return Err(format!("未知解码操作 {other:?}")),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arg {
    Key,
    Const(u64),
}

#[derive(Debug, Clone, Copy)]
pub struct Step {
    pub op: Op,
    pub arg: Arg,
    pub width: u32,
}

impl Step {
    pub fn at(op: Op, arg: Arg, width: u32) -> Step {
        Step { op, arg, width }
    }
}

pub fn compile(steps: &[Json]) -> Result<Vec<Step>, String> {
    let mut out = Vec::with_capacity(steps.len());
    for step in steps {
        let arr = step.as_arr().ok_or("解码链的步骤不是数组")?;
        if arr.len() < 2 || arr.len() > 3 {
            return Err("解码链步骤长度必须是 2 或 3".into());
        }
        let op = Op::parse(arr[0].as_str().ok_or("解码链步骤缺少操作名")?)?;
        let arg = match &arr[1] {
            Json::Str(s) if s == "k" => Arg::Key,
            Json::Str(s) => Arg::Const(parse_int_str(s)?),
            Json::Int(v) => Arg::Const(*v as u64),
            _ => return Err("解码链操作数类型不对".into()),
        };
        let width = match arr.get(2) {
            None => 64,
            Some(v) => v.as_i64().ok_or("解码链宽度不是整数")? as u32,
        };
        if !(1..=64).contains(&width) {
            return Err(format!("解码链宽度非法: {width}"));
        }
        out.push(Step { op, arg, width });
    }
    Ok(out)
}

pub fn parse_int_str(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (neg, body) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let v = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| format!("整数 {s}: {e}"))?
    } else {
        body.parse::<u64>().map_err(|e| format!("整数 {s}: {e}"))?
    };
    Ok(if neg { v.wrapping_neg() } else { v })
}

pub fn parse_int(value: &Json) -> Result<u64, String> {
    match value {
        Json::Int(v) => Ok(*v as u64),
        Json::Str(s) => parse_int_str(s),
        _ => Err(format!("不是整数: {value:?}")),
    }
}

pub fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

pub fn signed(v: u64, width: u32) -> i64 {
    let v = v & mask(width);
    if width < 64 && (v >> (width - 1)) & 1 == 1 {
        (v | !mask(width)) as i64
    } else {
        v as i64
    }
}

/// 对 value 依次应用步骤；`key` 用于解析 `"k"`。
pub fn apply(steps: &[Step], value: u64, key: Option<u64>, width: u32) -> u64 {
    let mut v = value & mask(width);
    for step in steps {
        let w = step.width;
        let m = mask(w);
        let a = match step.arg {
            Arg::Key => key.unwrap_or(0),
            Arg::Const(c) => c,
        };
        let x = v & m;
        let r: u128 = match step.op {
            Op::Add => (x as u128) + (a as u128),
            Op::Sub => (x as u128).wrapping_sub(a as u128),
            Op::Xor => (x ^ a) as u128,
            Op::And => (x & a) as u128,
            Op::Or => (x | a) as u128,
            Op::Mul => (x as u128) * ((a & m) as u128),
            Op::Shl => ((x as u128) << ((a & (w as u64 - 1)) as u32)) & (m as u128),
            Op::Shr => ((x >> ((a & (w as u64 - 1)) as u32)) as u128) & (m as u128),
            Op::Sar => {
                let shift = (a & (w as u64 - 1)) as u32;
                (signed(x, w) >> shift) as u128
            }
            Op::Rol => {
                let shift = (a & (w as u64 - 1)) as u32;
                if shift == 0 {
                    x as u128
                } else {
                    (((x << shift) | (x >> (w - shift))) & m) as u128
                }
            }
            Op::Ror => {
                let shift = (a & (w as u64 - 1)) as u32;
                if shift == 0 {
                    x as u128
                } else {
                    (((x >> shift) | (x << (w - shift))) & m) as u128
                }
            }
            Op::SignExtend => (signed(x, a as u32) as u128) & (u64::MAX as u128),
            Op::Trunc => x as u128,
        };
        v = match step.op {
            Op::SignExtend => r as u64,
            _ => (r as u64) & m,
        };
    }
    v
}
