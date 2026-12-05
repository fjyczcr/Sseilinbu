//! 表达式分析（对应原型的 `exprs.py`）。
//!
//! 把符号表达式拆成「表基址 + header 槽位 + 列 + 步长」：`parse_table_load` 认表访问，
//! `header_chain` 认 header 槽位解码链，`index_of` 认线性索引，`size_candidates`
//! 从除法的 probe 反推结构步长。

use crate::x86sym::{const_expr, linearize, mask, sym, walk, Expr, NotAChain, Step, StepArg};
use std::collections::{HashMap, HashSet};

pub const M64: u64 = u64::MAX;
pub const CHAINABLE: &[&str] = &[
    "add", "sub", "xor", "and", "or", "mul", "shl", "shr", "sar", "rol", "ror", "not",
];

pub fn leaves(e: &Expr, out: &mut HashSet<Expr>) {
    match e {
        Expr::Unknown | Expr::Const(_) => {}
        Expr::Sym(_) | Expr::Ld { .. } => {
            out.insert(e.clone());
        }
        Expr::Op { a, b, .. } => {
            leaves(a, out);
            if let Some(b) = b {
                leaves(b, out);
            }
        }
        Expr::Tr { e, .. } | Expr::Sx { e, .. } => leaves(e, out),
    }
}

pub fn leaves_of(e: &Expr) -> HashSet<Expr> {
    let mut out = HashSet::new();
    leaves(e, &mut out);
    out
}

pub fn subexpressions(e: &Expr, out: &mut Vec<Expr>) {
    match e {
        Expr::Unknown | Expr::Const(_) => return,
        _ => out.push(e.clone()),
    }
    match e {
        Expr::Op { a, b, .. } => {
            subexpressions(a, out);
            if let Some(b) = b {
                subexpressions(b, out);
            }
        }
        Expr::Tr { e, .. } | Expr::Sx { e, .. } => subexpressions(e, out),
        _ => {}
    }
}

pub fn size_of(e: &Expr) -> usize {
    let mut out = Vec::new();
    subexpressions(e, &mut out);
    out.len()
}

pub fn flatten_add(e: &Expr, out: &mut Vec<Expr>) {
    match e {
        Expr::Op {
            name,
            a,
            b: Some(b),
            w: 64,
        } if name == "add" => {
            flatten_add(a, out);
            flatten_add(b, out);
        }
        _ => out.push(e.clone()),
    }
}

pub fn is_mhy_load(x: &Expr) -> bool {
    match x {
        Expr::Ld { size: 4, addr } => match addr.as_ref() {
            Expr::Op { name, a, b, .. } if name == "add" => {
                **a == sym("MHY") && b.as_deref().map(|e| e.is_const()).unwrap_or(false)
            }
            _ => false,
        },
        _ => false,
    }
}

pub fn mhy_slot(x: &Expr) -> Option<u64> {
    if !is_mhy_load(x) {
        return None;
    }
    match x {
        Expr::Ld { addr, .. } => match addr.as_ref() {
            Expr::Op { b: Some(b), .. } => b.as_const(),
            _ => None,
        },
        _ => None,
    }
}

fn apply1(name: &str, x: u64, y: u64, w: u8) -> Result<u64, NotAChain> {
    let m = mask(w);
    let x = x & m;
    let y = y & m;
    let r = match name {
        "add" => x.wrapping_add(y),
        "sub" => x.wrapping_sub(y),
        "xor" => x ^ y,
        "and" => x & y,
        "or" => x | y,
        "mul" => x.wrapping_mul(y),
        "shl" => x.wrapping_shl((y & 63) as u32),
        "shr" => x.wrapping_shr((y & 63) as u32),
        "sar" => ((x as i64) >> ((y & 63) as u32)) as u64,
        "rol" => x.rotate_left((y & 63) as u32),
        "ror" => x.rotate_right((y & 63) as u32),
        other => return Err(NotAChain(format!("evaluate: unsupported op {other}"))),
    };
    Ok(r & m)
}

pub fn evaluate(e: &Expr, env: &HashMap<Expr, u64>) -> Result<u64, NotAChain> {
    if let Some(v) = env.get(e) {
        return Ok(*v);
    }
    match e {
        Expr::Unknown => Err(NotAChain("unknown".into())),
        Expr::Const(v) => Ok(*v),
        Expr::Tr { e, w } => Ok(evaluate(e, env)? & mask(*w)),
        Expr::Sx { e, frm } => {
            let v = evaluate(e, env)? & mask(*frm);
            let sign = 1u64 << (frm - 1);
            Ok(if v & sign != 0 { v.wrapping_sub(1u64 << frm) } else { v })
        }
        Expr::Op { name, a, b, w } => {
            let av = evaluate(a, env)?;
            if name == "mulhi" {
                let bv = evaluate(b.as_ref().ok_or_else(|| NotAChain("mulhi missing rhs".into()))?, env)?;
                return Ok(((av as u128 * bv as u128) >> 64) as u64);
            }
            if name == "not" {
                return Ok(!av & mask(*w));
            }
            if name == "neg" {
                return Ok(av.wrapping_neg() & mask(*w));
            }
            let bv = evaluate(b.as_ref().ok_or_else(|| NotAChain(format!("{name} missing rhs")))?, env)?;
            apply1(name, av, bv, *w)
        }
        other => Err(NotAChain(format!("free leaf {}", crate::x86sym::render(other)))),
    }
}

pub fn substitute(e: &Expr, env: &HashMap<Expr, u64>) -> Expr {
    if let Some(v) = env.get(e) {
        return const_expr(*v);
    }
    match e {
        Expr::Unknown | Expr::Const(_) | Expr::Sym(_) | Expr::Ld { .. } => e.clone(),
        Expr::Op { name, a, b, w } => {
            let a2 = substitute(a, env);
            let b2 = b.as_ref().map(|b| substitute(b, env));
            if matches!(name.as_str(), "mulhi" | "rol" | "ror") {
                return Expr::Op {
                    name: name.clone(),
                    a: Box::new(a2),
                    b: b2.map(Box::new),
                    w: *w,
                };
            }
            crate::x86sym::op(name, a2, b2, *w)
        }
        Expr::Tr { e, w } => crate::x86sym::trunc(&substitute(e, env), *w),
        Expr::Sx { e, frm } => crate::x86sym::sext(&substitute(e, env), *frm),
    }
}

pub fn path_to(e: &Expr, target: &Expr) -> Option<Vec<Expr>> {
    fn go(e: &Expr, target: &Expr, path: &mut Vec<Expr>) -> bool {
        path.push(e.clone());
        if e == target {
            return true;
        }
        let kids: Vec<&Expr> = match e {
            Expr::Op { a, b, .. } => {
                let mut v = vec![a.as_ref()];
                if let Some(b) = b {
                    v.push(b.as_ref());
                }
                v
            }
            Expr::Tr { e, .. } | Expr::Sx { e, .. } => vec![e.as_ref()],
            _ => Vec::new(),
        };
        for k in kids {
            if go(k, target, path) {
                return true;
            }
        }
        path.pop();
        false
    }
    let mut path = Vec::new();
    if go(e, target, &mut path) {
        Some(path)
    } else {
        None
    }
}

pub fn decode_chain(expr: &Expr, load: &Expr, index: Option<&Expr>) -> Option<Expr> {
    let path = path_to(expr, load)?;
    let allowed: HashSet<Expr> = match index {
        Some(i) => leaves_of(i),
        None => HashSet::new(),
    };
    let mut top = load.clone();
    for parent in path[..path.len() - 1].iter().rev() {
        match parent {
            Expr::Tr { .. } | Expr::Sx { .. } => {
                top = parent.clone();
                continue;
            }
            Expr::Op { name, a, b, .. } => {
                if !CHAINABLE.contains(&name.as_str()) {
                    break;
                }
                let Some(b) = b else {
                    top = parent.clone();
                    continue;
                };
                let in_a = walk(a).iter().any(|x| x == load);
                let sibling: &Expr = if in_a { b } else { a };
                if walk(sibling).iter().any(|x| x == load) {
                    break;
                }
                let sib_leaves = leaves_of(sibling);
                if !sibling.is_const() && !(!sib_leaves.is_empty() && sib_leaves.is_subset(&allowed)) {
                    break;
                }
                top = parent.clone();
            }
            _ => break,
        }
    }
    Some(top)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HArg {
    Const(u64),
    Key,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HStep {
    pub op: String,
    pub arg: HArg,
    pub w: u8,
}

pub fn normalise_header(steps: &[Step]) -> Vec<HStep> {
    let mut out = Vec::new();
    for st in steps {
        if matches!(st.name.as_str(), "sx" | "trunc") {
            continue;
        }
        let arg = match st.arg {
            StepArg::Key => HArg::Key,
            StepArg::Const(c) => {
                let a = c & 0xFFFF_FFFF;
                if matches!(st.name.as_str(), "add" | "sub" | "xor" | "or") && a == 0 {
                    continue;
                }
                if st.name == "mul" && a == 1 {
                    continue;
                }
                HArg::Const(a)
            }
        };
        out.push(HStep {
            op: st.name.clone(),
            arg,
            w: 32,
        });
    }
    out
}

pub fn inverse_steps(steps: &[HStep], value: u64) -> Result<u64, NotAChain> {
    let mut v = value & 0xFFFF_FFFF;
    for st in steps.iter().rev() {
        let a = match st.arg {
            HArg::Const(c) => c,
            HArg::Key => return Err(NotAChain("cannot invert key step".into())),
        };
        match st.op.as_str() {
            "add" => v = v.wrapping_sub(a) & 0xFFFF_FFFF,
            "sub" => v = v.wrapping_add(a) & 0xFFFF_FFFF,
            "xor" => v ^= a,
            other => return Err(NotAChain(format!("cannot invert {other}"))),
        }
    }
    Ok(v)
}

pub fn header_chain(term: &Expr) -> Option<(u64, Vec<HStep>)> {
    let ls = leaves_of(term);
    if ls.len() != 1 {
        return None;
    }
    let load = ls.iter().next()?.clone();
    if !is_mhy_load(&load) {
        return None;
    }
    let (steps, keys) = linearize(term, &|y: &Expr| *y == load).ok()?;
    if !keys.is_empty() {
        return None;
    }
    let steps = normalise_header(&steps);
    if !steps.iter().all(|s| matches!(s.op.as_str(), "add" | "sub" | "xor")) {
        return None;
    }
    Some((mhy_slot(&load)?, steps))
}

pub fn index_of(terms: &[Expr]) -> Option<(Expr, u64, u64)> {
    let mut subs = Vec::new();
    for t in terms {
        subexpressions(t, &mut subs);
    }
    let mut wanted = HashSet::new();
    for t in terms {
        leaves(t, &mut wanted);
    }
    let mut uniq: Vec<Expr> = subs.into_iter().collect::<HashSet<_>>().into_iter().collect();
    uniq.sort_by_key(|e| (size_of(e), crate::x86sym::render(e)));
    let mut linear: Vec<(Expr, u64, u64)> = Vec::new();
    for x in uniq {
        let lx = leaves_of(&x);
        if !wanted.is_subset(&lx) {
            continue;
        }
        let mut f = [0u64; 3];
        let mut ok = true;
        for (i, v) in [0u64, 1, 2].into_iter().enumerate() {
            let mut env = HashMap::new();
            env.insert(x.clone(), v);
            let mut sum = 0u64;
            for t in terms {
                match evaluate(t, &env) {
                    Ok(e) => sum = sum.wrapping_add(e),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                break;
            }
            f[i] = sum;
        }
        if !ok {
            continue;
        }
        if f[2].wrapping_sub(f[1]) == f[1].wrapping_sub(f[0]) {
            let stride = f[1].wrapping_sub(f[0]);
            if stride > 0 && stride < 0x10000 {
                linear.push((x, stride, f[0] & 0xFFFF_FFFF));
            }
        }
    }
    if linear.is_empty() {
        return None;
    }
    let clean: Vec<(Expr, u64, u64)> = linear.iter().filter(|c| c.2 == 0).cloned().collect();
    if clean.is_empty() {
        return Some(linear[0].clone());
    }
    let mut best = clean[0].clone();
    for c in &clean[1..] {
        if (c.1, size_of(&c.0)) > (best.1, size_of(&best.0)) {
            best = c.clone();
        }
    }
    Some(best)
}

#[derive(Debug, Clone)]
pub struct TableLoad {
    pub base: String,
    pub slot: i64,
    pub header_steps: Vec<HStep>,
    pub stride: u64,
    pub column: u64,
    pub width: u32,
    pub index: Option<Expr>,
    pub load: Expr,
}

pub fn parse_table_load(load: &Expr) -> Option<TableLoad> {
    let Expr::Ld { size, addr } = load else {
        return None;
    };
    let mut terms = Vec::new();
    flatten_add(addr, &mut terms);
    if terms
        .iter()
        .filter(|t| **t == sym("HDR") || **t == sym("STARTUP"))
        .count()
        != 1
    {
        return None;
    }
    let base_pos = terms.iter().position(|t| *t == sym("HDR") || *t == sym("STARTUP"))?;
    let base = terms[base_pos].clone();
    let mut rest = terms.clone();
    rest.remove(base_pos);
    let mut headers: Vec<(Expr, (u64, Vec<HStep>))> = Vec::new();
    for t in &rest {
        let ls = leaves_of(t);
        if ls.len() != 1 {
            continue;
        }
        let only = ls.iter().next().unwrap();
        if !is_mhy_load(only) {
            continue;
        }
        if let Some(h) = header_chain(t) {
            headers.push((t.clone(), h));
        }
    }
    if headers.len() != 1 {
        return None;
    }
    let (term, (slot, steps)) = headers.into_iter().next().unwrap();
    let others: Vec<Expr> = rest.into_iter().filter(|t| *t != term).collect();
    let mut column = others
        .iter()
        .filter_map(|t| t.as_const())
        .fold(0u64, |a, b| a.wrapping_add(b))
        & 0xFFFF_FFFF;
    let idx_terms: Vec<Expr> = others.iter().filter(|t| !t.is_const()).cloned().collect();
    let mut stride = 0u64;
    let mut index = None;
    if !idx_terms.is_empty() {
        let (ix, st, extra) = index_of(&idx_terms)?;
        index = Some(ix);
        stride = st;
        column = column.wrapping_add(extra) & 0xFFFF_FFFF;
    }
    Some(TableLoad {
        base: match &base {
            Expr::Sym(s) => s.clone(),
            _ => String::new(),
        },
        slot: slot as i64,
        header_steps: steps,
        stride,
        column,
        width: (*size as u32) * 8,
        index,
        load: load.clone(),
    })
}

pub fn pointer_row(load: &Expr) -> Option<TableLoad> {
    let Expr::Ld { size, addr } = load else {
        return None;
    };
    let (p, col) = match addr.as_ref() {
        Expr::Op { name, a, b, .. } if name == "add" => match b.as_deref().and_then(|b| b.as_const()) {
            Some(c) => (a.as_ref(), c),
            None => (addr.as_ref(), 0),
        },
        _ => (addr.as_ref(), 0),
    };
    if let Expr::Ld { size: 8, addr: q } = p {
        if let Expr::Op { name, a, b, .. } = q.as_ref() {
            if name == "add" {
                if let (Expr::Sym(_), Some(b)) = (a.as_ref(), b.as_deref()) {
                    if let Some(v) = b.as_const() {
                        return Some(TableLoad {
                            base: format!("PTR{v:#x}"),
                            slot: -1,
                            header_steps: Vec::new(),
                            stride: 0,
                            column: col & 0xFFFF_FFFF,
                            width: (*size as u32) * 8,
                            index: None,
                            load: load.clone(),
                        });
                    }
                }
            }
        }
    }
    None
}

pub fn division_nodes(e: &Expr) -> Vec<Expr> {
    fn visit(x: &Expr, parents: &mut Vec<Expr>, out: &mut Vec<Expr>) {
        match x {
            Expr::Unknown | Expr::Const(_) | Expr::Sym(_) | Expr::Ld { .. } => return,
            _ => {}
        }
        if let Expr::Op { name, .. } = x {
            if name == "mulhi" {
                let mut top = x.clone();
                for p in parents.iter().rev() {
                    let ok = match p {
                        Expr::Tr { .. } => true,
                        Expr::Op { name, b, .. } => {
                            matches!(name.as_str(), "shr" | "sar" | "and")
                                && b.as_deref().map(|e| e.is_const()).unwrap_or(false)
                        }
                        _ => false,
                    };
                    if ok {
                        top = p.clone();
                    } else {
                        break;
                    }
                }
                out.push(top);
            }
        }
        let kids: Vec<Expr> = match x {
            Expr::Op { a, b, .. } => {
                let mut v = vec![(**a).clone()];
                if let Some(b) = b {
                    v.push((**b).clone());
                }
                v
            }
            Expr::Tr { e, .. } | Expr::Sx { e, .. } => vec![(**e).clone()],
            _ => Vec::new(),
        };
        for k in kids {
            parents.push(x.clone());
            visit(&k, parents, out);
            parents.pop();
        }
    }
    let mut out = Vec::new();
    let mut parents = Vec::new();
    visit(e, &mut parents, &mut out);
    out
}

pub fn event_exprs(ev: &crate::x86sym::Event) -> Vec<Expr> {
    let raw: Vec<Expr> = match ev.kind {
        "call" => ev.args.values().cloned().collect(),
        "store" => [ev.value.clone(), ev.address.clone()].into_iter().flatten().collect(),
        "ret" => ev.value.clone().into_iter().collect(),
        "op" => [ev.value.clone(), ev.value2.clone()].into_iter().flatten().collect(),
        _ => Vec::new(),
    };
    raw.into_iter().filter(|e| *e != Expr::Unknown).collect()
}

pub struct SizeCandidate {
    pub slot: u64,
    pub header: Vec<HStep>,
    pub ratio: f64,
}

pub fn size_candidates(states: &[(u32, crate::x86sym::State)]) -> Vec<SizeCandidate> {
    let probe: u64 = 7 * 11 * 13 * 17 * 19 * 64 * 5 * 3;
    let mut out = Vec::new();
    let mut seen: HashSet<Expr> = HashSet::new();
    for (_, st) in states {
        for ev in &st.events {
            for e in event_exprs(ev) {
                for node in division_nodes(&e) {
                    let ls = leaves_of(&node);
                    if ls.len() != 1 {
                        continue;
                    }
                    let load = ls.iter().next().unwrap().clone();
                    if !is_mhy_load(&load) || seen.contains(&load) {
                        continue;
                    }
                    let mut header: Option<Vec<HStep>> = None;
                    for x in walk(&node) {
                        if x == Expr::Unknown {
                            continue;
                        }
                        if !matches!(x, Expr::Op { .. } | Expr::Tr { .. } | Expr::Sx { .. }) {
                            continue;
                        }
                        if leaves_of(&x) != {
                            let mut s = HashSet::new();
                            s.insert(load.clone());
                            s
                        } {
                            continue;
                        }
                        let has_mulhi = walk(&x)
                            .iter()
                            .any(|y| matches!(y, Expr::Op { name, .. } if name == "mulhi"));
                        if has_mulhi {
                            continue;
                        }
                        if let Some((_, steps)) = header_chain(&x) {
                            if header.as_ref().map(|h| steps.len() > h.len()).unwrap_or(true) {
                                header = Some(steps);
                            }
                        }
                    }
                    let Some(header) = header else { continue };
                    let val = match inverse_steps(&header, probe) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let mut env = HashMap::new();
                    env.insert(load.clone(), val);
                    let got = match evaluate(&node, &env) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    if got != 0 {
                        seen.insert(load.clone());
                        if let Some(slot) = mhy_slot(&load) {
                            out.push(SizeCandidate {
                                slot,
                                header,
                                ratio: probe as f64 / got as f64,
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn header_exprs(states: &[(u32, crate::x86sym::State)]) -> HashSet<(u64, Vec<HStep>)> {
    let mut out = HashSet::new();
    for (_, st) in states {
        for ev in &st.events {
            for e in event_exprs(ev) {
                for x in walk(&e) {
                    if x == Expr::Unknown {
                        continue;
                    }
                    if !matches!(x, Expr::Op { .. } | Expr::Sx { .. } | Expr::Tr { .. }) {
                        continue;
                    }
                    if let Some((slot, steps)) = header_chain(&x) {
                        if !steps.is_empty() {
                            out.insert((slot, steps));
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn only_depends_on(e: &Expr, var: &Expr) -> bool {
    let ls = leaves_of(e);
    ls.len() == 1 && ls.contains(var)
}

#[allow(dead_code)]
fn _silence(_: u64) -> u64 {
    M64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x86sym::{const_expr, op};

    #[test]
    fn flattens_add_and_finds_header() {
        // MHY 槽位 0x40，加 0x18：header_chain 应给出 (0x40, [add 0x18])
        let load = Expr::Ld {
            size: 4,
            addr: Box::new(op("add", sym("MHY"), Some(const_expr(0x40)), 64)),
        };
        let term = op("add", load.clone(), Some(const_expr(0x18)), 64);
        let (slot, steps) = header_chain(&term).expect("header chain");
        assert_eq!(slot, 0x40);
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].op, "add");
        assert_eq!(steps[0].arg, HArg::Const(0x18));
        assert_eq!(inverse_steps(&steps, 0x1234).unwrap(), 0x1234 - 0x18);
    }

    #[test]
    fn parses_table_load_with_index() {
        // HDR + MHY[0x70] + x*4 + 8
        let header = op(
            "add",
            Expr::Ld {
                size: 4,
                addr: Box::new(op("add", sym("MHY"), Some(const_expr(0x70)), 64)),
            },
            Some(const_expr(0x10)),
            64,
        );
        let scaled = op("mul", sym("x"), Some(const_expr(4)), 64);
        let addr = op(
            "add",
            op("add", sym("HDR"), Some(header), 64),
            Some(op("add", scaled, Some(const_expr(8)), 64)),
            64,
        );
        let load = Expr::Ld {
            size: 8,
            addr: Box::new(addr),
        };
        let tl = parse_table_load(&load).expect("table load");
        assert_eq!(tl.base, "HDR");
        assert_eq!(tl.slot, 0x70);
        assert_eq!(tl.stride, 4);
        assert_eq!(tl.column, 0x18);
        assert_eq!(tl.width, 64);
    }
}
