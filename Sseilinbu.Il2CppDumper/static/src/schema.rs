//! 从元数据 + 序列化代码静态还原 proto schema（message / 字段号 / wire type / enum）。

#![allow(clippy::type_complexity)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use crate::json::Json;
use crate::metadata::*;
use crate::serializers::{Access, Serializers};

#[derive(Debug, Clone, Default)]
pub struct ProtoField {
    pub name: String,
    pub offset: Option<u32>,
    pub number: Option<u32>,
    pub label: String,
    pub ty: String,
    pub oneof: Option<String>,
    pub candidates: BTreeSet<u32>,
    pub factory: Option<u32>,
    pub type_index: u32,
    pub owner: u32,
    pub note: String,
    pub wires: BTreeSet<u8>,
}

#[derive(Debug, Clone)]
pub struct ProtoMsg {
    pub index: u32,
    pub name: String,
    pub cmd_id: Option<u32>,
    pub merge_from: u32,
    pub write_to: u32,
    pub fields: Vec<ProtoField>,
    pub virtualized: bool,
    /// 声明它的外层消息索引（嵌套消息才有）；渲染时据此放进父 message 内部。
    pub parent: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ProtoEnum {
    pub index: u32,
    pub name: String,
    pub values: Vec<(String, i64)>,
    /// 声明它的外层类型索引（嵌套枚举才有）；渲染时据此放进 message 内部。
    pub parent: Option<u32>,
}

fn scalar_name(kind: u8, wire: Option<u8>) -> Option<&'static str> {
    Some(match kind {
        TYPE_BOOLEAN => "bool",
        TYPE_I4 => match wire {
            Some(5) => "sfixed32",
            _ => "int32",
        },
        TYPE_U4 => match wire {
            Some(5) => "fixed32",
            _ => "uint32",
        },
        TYPE_I8 => match wire {
            Some(1) => "sfixed64",
            _ => "int64",
        },
        TYPE_U8 => match wire {
            Some(1) => "fixed64",
            _ => "uint64",
        },
        TYPE_R4 => "float",
        TYPE_R8 => "double",
        TYPE_STRING => "string",
        _ => return None,
    })
}

pub struct Schema<'a> {
    pub md: &'a Metadata,
    sz: Serializers<'a>,
    pub types: Rc<Vec<TypeDef>>,
    children: HashMap<u32, Vec<u32>>,
    pub base: Option<u32>,
    pub cmd_name: Option<String>,
    pub roles: HashMap<&'static str, String>,
    pub message_set: BTreeSet<u32>,
    pub bytestrings: HashSet<u32>,
    defaults: HashMap<u32, (u32, u32)>,
    /// type_info 使用点 RVA → 类型索引；序列化器里 `lea` 出来的类型指针靠它还原。
    klass_map: HashMap<u64, u32>,
}

impl<'a> Schema<'a> {
    pub fn new(md: &'a Metadata) -> Result<Self, String> {
        let funcs = md.exe.funcs()?.clone();
        let klass_map = md.type_info_rvas()?;
        let km = klass_map.clone();
        let sz = Serializers::new(&md.exe, funcs, move |rva| km.get(&rva).copied().map(|v| v as usize))?;
        let types = md.types()?;
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for t in types.iter() {
            if let Some(p) = md.parent_typedef(t)? {
                children.entry(p).or_default().push(t.index);
            }
        }
        let defaults = md.default_values()?;
        Ok(Self {
            md,
            sz,
            types,
            children,
            base: None,
            cmd_name: None,
            roles: HashMap::new(),
            message_set: BTreeSet::new(),
            bytestrings: HashSet::new(),
            defaults,
            klass_map,
        })
    }

    pub fn type_at(&self, i: u32) -> &TypeDef {
        &self.types[i as usize]
    }

    fn method_names(&self, i: u32) -> Result<HashSet<String>, String> {
        Ok(self.md.methods(self.type_at(i))?.into_iter().map(|m| m.name).collect())
    }

    /// 返回「常量 UInt16 的方法」最常见的父类与方法名。
    pub fn find_base(&self) -> Result<Option<(u32, String)>, String> {
        let mut votes: HashMap<u32, usize> = HashMap::new();
        let mut names: HashMap<String, usize> = HashMap::new();
        for t in self.types.iter() {
            if t.method_count == 0 {
                continue;
            }
            for m in self.md.methods(t)? {
                if m.rva == 0 || m.name == ".ctor" || m.return_type < 0 {
                    continue;
                }
                if self.sz.u16_constant(m.rva).is_none() {
                    continue;
                }
                if self.md.il2cpp_type(m.return_type as u32)?.kind != TYPE_U2 {
                    continue;
                }
                if let Some(p) = self.md.parent_typedef(t)? {
                    *votes.entry(p).or_default() += 1;
                    *names.entry(m.name.clone()).or_default() += 1;
                }
            }
        }
        let base = votes.into_iter().max_by_key(|&(_, v)| v).map(|(k, _)| k);
        let name = names.into_iter().max_by_key(|&(_, v)| v).map(|(k, _)| k);
        Ok(match (base, name) {
            (Some(b), Some(n)) => Some((b, n)),
            _ => None,
        })
    }

    pub fn descendants(&self, base: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut todo: Vec<u32> = self.children.get(&base).cloned().unwrap_or_default();
        let mut seen = HashSet::new();
        while let Some(i) = todo.pop() {
            if !seen.insert(i) {
                continue;
            }
            out.push(i);
            if let Some(kids) = self.children.get(&i) {
                todo.extend(kids.iter().copied());
            }
        }
        out.sort_unstable();
        out
    }

    pub fn is_enum(&self, t: &TypeDef) -> bool {
        if t.field_count == 0 {
            return false;
        }
        self.md
            .fields(t)
            .map(|fs| fs.iter().any(|f| f.name == "value__"))
            .unwrap_or(false)
    }

    /// 判别字段：嵌套枚举，且 0 值成员叫 None 或 11 位混淆名（与 Capy 的 `_case_enum` 一致）。
    fn case_enum(&self, owner: &TypeDef, f: &Field) -> Option<u32> {
        let ty = self.safe_type(f.type_index)?;
        if ty.kind != TYPE_VALUETYPE || !owner.nested.contains(&(ty.data as u32)) {
            return None;
        }
        let e = self.type_at(ty.data as u32);
        if !self.is_enum(e) {
            return None;
        }
        let mut zero_name = None;
        for x in self.md.fields(e).unwrap_or_default().iter() {
            if x.name == "value__" {
                continue;
            }
            if let Some(Json::Int(0)) = self.md.constant(x.index, &self.defaults).ok().flatten() {
                zero_name = Some(x.name.clone());
                break;
            }
        }
        let name = zero_name?;
        let obfuscated = name.len() == 11 && name.bytes().all(|b| b.is_ascii_uppercase());
        if name == "None" || obfuscated {
            Some(ty.data as u32)
        } else {
            None
        }
    }

    /// wire 类型是否与字段的实际类型兼容（用于在 offset/alternative 之间消歧）。
    fn wire_fits(&self, type_index: u32, wire: u8) -> bool {
        let Some(ty) = self.safe_type(type_index) else {
            return false;
        };
        if ty.kind == TYPE_GENERICINST {
            if wire == 2 {
                return true;
            }
            return self
                .md
                .generic_class(ty.data as u32)
                .map(|(_, args)| args.len() == 1 && self.scalar_fits(&args[0], wire))
                .unwrap_or(false);
        }
        if wire == 2 {
            return matches!(ty.kind, TYPE_STRING | TYPE_CLASS | TYPE_SZARRAY | TYPE_OBJECT);
        }
        self.scalar_fits(&ty, wire)
    }

    fn scalar_fits(&self, ty: &Il2CppType, wire: u8) -> bool {
        let k = ty.kind;
        match wire {
            0 => {
                matches!(
                    k,
                    TYPE_BOOLEAN
                        | TYPE_I1
                        | TYPE_U1
                        | TYPE_I2
                        | TYPE_U2
                        | TYPE_I4
                        | TYPE_U4
                        | TYPE_I8
                        | TYPE_U8
                        | TYPE_CHAR
                ) || (k == TYPE_VALUETYPE
                    && (ty.data as usize) < self.types.len()
                    && self.is_enum(self.type_at(ty.data as u32)))
            }
            5 => matches!(k, TYPE_I4 | TYPE_U4 | TYPE_R4),
            1 => matches!(k, TYPE_I8 | TYPE_U8 | TYPE_R8),
            _ => false,
        }
    }

    pub fn is_bytestring(&self, t: &TypeDef) -> Result<bool, String> {
        let mut has_bytes = false;
        let mut has_empty = false;
        for f in self.md.fields(t)? {
            if f.offset.is_some() && self.md.type_name(f.type_index, false)? == "byte[]" {
                has_bytes = true;
            }
            let ty = self.md.il2cpp_type(f.type_index)?;
            if f.is_static() && ty.kind == TYPE_CLASS && ty.data == t.index as u64 {
                has_empty = true;
            }
        }
        Ok(has_bytes && has_empty)
    }

    pub fn is_generic_definition(&self, t: &TypeDef) -> Result<bool, String> {
        for f in self.md.fields(t)? {
            let k = self.md.il2cpp_type(f.type_index)?.kind;
            if k == TYPE_VAR || k == TYPE_MVAR {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn is_reflection(&self, mut i: u32) -> Result<bool, String> {
        for _ in 0..16 {
            let t = self.type_at(i);
            if t.namespace.ends_with("Protobuf.Reflection") {
                return Ok(true);
            }
            match t.declaring {
                None => return Ok(false),
                Some(d) => {
                    let ty = self.md.il2cpp_type(d)?;
                    if ty.data >= self.types.len() as u64 {
                        return Ok(false);
                    }
                    i = ty.data as u32;
                }
            }
        }
        Ok(false)
    }

    pub fn parser_classes(&self) -> Result<Vec<u32>, String> {
        let mut out = Vec::new();
        for t in self.types.iter() {
            if t.field_count == 0 {
                continue;
            }
            for f in self.md.fields(t)? {
                if !f.is_static() {
                    continue;
                }
                let ty = self.md.il2cpp_type(f.type_index)?;
                if ty.kind != TYPE_GENERICINST {
                    continue;
                }
                let (gc, _args) = self.md.generic_class(ty.data as u32)?;
                if self.md.typedef_name(gc, false)?.starts_with("MessageParser") {
                    out.push(t.index);
                    break;
                }
            }
        }
        Ok(out)
    }

    fn serializer_roles(&self, base: Option<u32>, classes: &[u32]) -> Result<HashMap<&'static str, String>, String> {
        let (pool, names): (Vec<u32>, HashSet<String>) = match base {
            Some(b) => (
                self.descendants(b).into_iter().take(400).collect(),
                self.method_names(b)?,
            ),
            None => {
                let pool: Vec<u32> = classes.iter().copied().take(400).collect();
                let mut counts: HashMap<String, usize> = HashMap::new();
                for &i in &pool {
                    for n in self.method_names(i)? {
                        *counts.entry(n).or_default() += 1;
                    }
                }
                let names = counts
                    .into_iter()
                    .filter(|(_, c)| *c >= pool.len() / 2)
                    .map(|(n, _)| n)
                    .collect();
                (pool, names)
            }
        };
        let mut write_score: HashMap<String, usize> = HashMap::new();
        let mut read_score: HashMap<String, usize> = HashMap::new();
        let mut sz = Serializers::new(&self.md.exe, self.md.exe.funcs()?.clone(), {
            let km = self.klass_map.clone();
            move |rva| km.get(&rva).copied().map(|v| v as usize)
        })?;
        for &i in &pool {
            for m in self.md.methods(self.type_at(i))? {
                if !names.contains(&m.name) || m.rva == 0 {
                    continue;
                }
                if !sz.looks_like_serializer(m.rva)? {
                    continue;
                }
                *write_score.entry(m.name.clone()).or_default() += sz.writes(m.rva, &HashMap::new())?.len();
                *read_score.entry(m.name.clone()).or_default() += sz.reads(m.rva)?.len();
            }
        }
        let mut roles = HashMap::new();
        if let Some((n, _)) = write_score.into_iter().max_by_key(|&(_, v)| v) {
            roles.insert("write", n);
        }
        if let Some((n, _)) = read_score.into_iter().max_by_key(|&(_, v)| v) {
            roles.insert("read", n);
        }
        Ok(roles)
    }

    pub fn build(&mut self) -> Result<(), String> {
        let parsers = self.parser_classes()?;
        let found = self.find_base()?;
        let (mut base, mut cmd_name, mut classes) = match found {
            Some((b, n)) => (Some(b), Some(n), self.descendants(b)),
            None => (None, None, Vec::new()),
        };
        if base.is_none() || (parsers.len() > 100 && classes.len() > 3 * parsers.len()) {
            base = None;
            classes = parsers;
            cmd_name = None;
        }
        let mut kept = Vec::new();
        for i in classes {
            let t = self.type_at(i);
            if self.is_generic_definition(t)? || self.is_reflection(i)? {
                continue;
            }
            kept.push(i);
        }
        self.base = base;
        self.cmd_name = cmd_name;
        self.roles = self.serializer_roles(base, &kept)?;
        // 过滤“只是继承自消息基类、但没有序列化实现的包装类”（RepeatedField 元素包装等）。
        // 空消息保留——参考 proto 里存在空嵌套消息。
        let serializers: Vec<String> = self.roles.values().cloned().collect();
        kept.retain(|&i| {
            let t = self.type_at(i);
            let empty = self.md.fields(t).map(|f| f.is_empty()).unwrap_or(false);
            if empty || serializers.is_empty() {
                return true;
            }
            self.md
                .methods(t)
                .map(|ms| ms.iter().any(|m| serializers.contains(&m.name)))
                .unwrap_or(true)
        });
        self.bytestrings = kept
            .iter()
            .copied()
            .filter(|&i| self.is_bytestring(self.type_at(i)).unwrap_or(false))
            .collect();
        self.message_set = kept.iter().copied().filter(|i| !self.bytestrings.contains(i)).collect();
        Ok(())
    }

    fn is_bookkeeping(&self, f: &Field) -> Result<bool, String> {
        if f.name.contains("_hasBits") || f.name.contains("_extensions") || f.name.contains("_unknownFields") {
            return Ok(true);
        }
        Ok(self
            .md
            .type_name(f.type_index, true)
            .map(|n| n.contains("UnknownFieldSet"))
            .unwrap_or(false))
    }

    /// 安全读取 Il2CppType：越界/溢出的索引返回 None（混淆元数据里存在哨兵值）。
    fn safe_type(&self, index: u32) -> Option<Il2CppType> {
        if index >= 1 << 28 {
            return None;
        }
        self.md.il2cpp_type(index).ok()
    }

    fn element(&self, index: u32, wire: Option<u8>, _owner: u32) -> Result<String, String> {
        let Some(ty) = self.safe_type(index) else {
            return Ok("bytes".to_string());
        };
        if let Some(s) = scalar_name(ty.kind, wire) {
            return Ok(s.to_string());
        }
        if ty.kind == TYPE_CLASS || ty.kind == TYPE_VALUETYPE {
            let i = ty.data as u32;
            if self.message_set.contains(&i) {
                return Ok(self.type_at(i).name.clone());
            }
            if self.bytestrings.contains(&i) {
                return Ok("bytes".to_string());
            }
            if (i as usize) < self.types.len() && self.is_enum(self.type_at(i)) {
                return Ok(self.type_at(i).name.clone());
            }
        }
        if ty.kind == TYPE_SZARRAY {
            return Ok("bytes".to_string());
        }
        let n = self.md.type_name(index, true).unwrap_or_else(|_| "bytes".to_string());
        Ok(match n.as_str() {
            "Byte[]" => "bytes".to_string(),
            "object" | "Object" | "System.Object" => "bytes".to_string(),
            "UInt32" => "uint32".to_string(),
            "Int32" => "int32".to_string(),
            "UInt64" => "uint64".to_string(),
            "Int64" => "int64".to_string(),
            "Boolean" => "bool".to_string(),
            "Single" => "float".to_string(),
            "Double" => "double".to_string(),
            "String" => "string".to_string(),
            other => other.to_string(),
        })
    }

    /// (label, type)
    fn proto_type(&self, index: u32, wire: Option<u8>, owner: u32) -> Result<(String, String), String> {
        let Some(ty) = self.safe_type(index) else {
            return Ok((String::new(), "bytes".to_string()));
        };
        if ty.kind == TYPE_SZARRAY {
            let elem = self.element(ty.data as u32, wire, owner)?;
            return Ok(("repeated".to_string(), elem));
        }
        if ty.kind == TYPE_GENERICINST {
            if let Ok((_gc, args)) = self.md.generic_class(ty.data as u32) {
                if args.len() == 1 {
                    let elem = self.element(args[0].index, wire, owner)?;
                    return Ok(("repeated".to_string(), elem));
                }
                if args.len() == 2 {
                    let k = self.element(args[0].index, None, owner)?;
                    let v = self.element(args[1].index, None, owner)?;
                    return Ok((String::new(), format!("map<{}, {}>", k, v)));
                }
            }
        }
        Ok(("".to_string(), self.element(index, wire, owner)?))
    }

    pub fn message(&mut self, index: u32) -> Result<ProtoMsg, String> {
        let t = self.type_at(index).clone();
        let methods = self.md.methods(&t)?;
        let fields = self.md.fields(&t)?;
        let mut cmd_id = None;
        if let Some(n) = &self.cmd_name {
            if let Some(m) = methods.iter().find(|m| &m.name == n && m.rva > 0) {
                cmd_id = self.sz.u16_constant(m.rva);
            }
        }
        let merge_from = self
            .roles
            .get("read")
            .and_then(|n| methods.iter().find(|m| &m.name == n).map(|m| m.rva))
            .unwrap_or(0);
        let write_to = self
            .roles
            .get("write")
            .and_then(|n| methods.iter().find(|m| &m.name == n).map(|m| m.rva))
            .unwrap_or(0);
        // 静态字段在 .cctor 里预置的 tag（Capy codec_tags）：只有静态字段才可能命中。
        let statics: HashSet<i64> = fields
            .iter()
            .filter(|f| f.is_static() && f.token & 0x0400_0000 != 0)
            .map(|f| (f.token & 0xFFFFFF) as i64)
            .collect();
        let mut codecs: HashMap<i64, (u32, Option<u32>)> = HashMap::new();
        if !statics.is_empty() {
            if let Some(cctor) = methods.iter().find(|m| m.name == ".cctor" && m.rva > 0) {
                codecs = self.sz.codec_tags(cctor.rva, &statics)?;
            }
        }
        let mut accesses: Vec<Access> = Vec::new();
        if merge_from > 0 {
            accesses.extend(self.sz.reads(merge_from)?);
        }

        if write_to > 0 {
            accesses.extend(self.sz.writes(write_to, &codecs)?);
        }
        let virtualized = merge_from > 0
            && self
                .sz
                .instructions(merge_from, 8)?
                .first()
                .map(|i| i.mnemonic == "jmp")
                .unwrap_or(false);
        // 与 Capy 一致：一个 access 可能同时给出 offset/alternative，按字段真实类型与 wire 兼容性挑一个。
        let kind_at: HashMap<i64, u32> = fields
            .iter()
            .filter_map(|f| f.offset.map(|o| (o as i64, f.type_index)))
            .collect();
        let mut by_offset: HashMap<i64, Vec<&Access>> = HashMap::new();
        for a in &accesses {
            let options: Vec<i64> = [a.offset, a.alternative].into_iter().flatten().collect();
            let fitting = options
                .iter()
                .copied()
                .find(|o| kind_at.get(o).is_some_and(|&ti| self.wire_fits(ti, (a.tag & 7) as u8)));
            if let Some(o) = fitting.or(a.offset) {
                by_offset.entry(o).or_default().push(a);
            }
        }
        let mut out = Vec::new();

        // oneof：与 Capy 相同的配对法 —— 一个 object 存储字段 + 一个嵌套枚举判别字段。
        // 判别枚举的 0 值成员必须叫 None 或 11 位混淆名（与 Capy 的 _case_enum 一致）。
        let mut object_fields: Vec<&Field> = Vec::new();
        let mut case_fields: Vec<&Field> = Vec::new();
        for f in fields.iter() {
            if f.offset.is_none() {
                continue;
            }
            if self.case_enum(&t, f).is_some() {
                case_fields.push(f);
            } else if matches!(
                self.md.type_name(f.type_index, false).as_deref(),
                Ok("Object") | Ok("object") | Ok("System.Object")
            ) {
                object_fields.push(f);
            }
        }
        // 配对优先用 access 的 offset 证据：writer/reader 里每个 case 的 tag 会落在
        // 对应存储字段的 offset 上，用它给存储字段挑判别枚举；没有证据时才退回声明顺序。
        let enum_consts: Vec<(usize, Vec<u32>)> = case_fields
            .iter()
            .enumerate()
            .map(|(i, case)| {
                let mut consts = Vec::new();
                if let Ok(cty) = self.md.il2cpp_type(case.type_index) {
                    let enum_t = self.type_at(cty.data as u32).clone();
                    for ef in self.md.fields(&enum_t).unwrap_or_default().iter() {
                        if ef.name == "value__" {
                            continue;
                        }
                        if let Some(Json::Int(v)) = self.md.constant(ef.index, &self.defaults).unwrap_or(None) {
                            let num = v as u32;
                            if num != 0 {
                                consts.push(num);
                            }
                        }
                    }
                }
                (i, consts)
            })
            .collect();
        let mut used_case: HashSet<usize> = HashSet::new();
        let mut pairs: Vec<(&Field, &Field)> = Vec::new();
        for obj in object_fields.iter() {
            let Some(obj_off) = obj.offset else { continue };
            let tags: HashSet<u32> = by_offset
                .get(&(obj_off as i64))
                .into_iter()
                .flatten()
                .map(|a| a.tag >> 3)
                .collect();
            let mut best: Option<(usize, usize)> = None;
            for (ci, consts) in enum_consts.iter() {
                if used_case.contains(ci) {
                    continue;
                }
                let score = consts.iter().filter(|c| tags.contains(c)).count();
                if score > 0 && best.is_none_or(|(s, _)| score > s) {
                    best = Some((score, *ci));
                }
            }
            let ci = match best {
                Some((_, ci)) => ci,
                None => match (0..case_fields.len()).find(|i| !used_case.contains(i)) {
                    Some(ci) => ci,
                    None => continue,
                },
            };
            used_case.insert(ci);
            pairs.push((obj, case_fields[ci]));
        }
        let mut used_numbers: HashSet<u32> = HashSet::new();
        let mut paired: HashSet<String> = HashSet::new();
        for (obj, case) in pairs {
            let (Some(obj_off), Some(case_off)) = (obj.offset, case.offset) else {
                continue;
            };
            let Ok(cty) = self.md.il2cpp_type(case.type_index) else {
                continue;
            };
            let enum_t = self.type_at(cty.data as u32).clone();
            for ef in self.md.fields(&enum_t).unwrap_or_default().iter() {
                if ef.name == "value__" {
                    continue;
                }
                let Some(Json::Int(v)) = self.md.constant(ef.index, &self.defaults).unwrap_or(None) else {
                    continue;
                };
                let num = v as u32;
                if num == 0 || !used_numbers.insert(num) {
                    continue;
                }
                let mut hits: Vec<&Access> = Vec::new();
                for o in [obj_off as i64, case_off as i64] {
                    for a in by_offset.get(&o).into_iter().flatten() {
                        if a.tag >> 3 == num {
                            hits.push(a);
                        }
                    }
                }
                let wires: BTreeSet<u8> = hits.iter().map(|a| (a.tag & 7) as u8).collect();
                let wire = wires.iter().next().copied().unwrap_or(2);
                let mut tyname: Option<String> = hits
                    .iter()
                    .find_map(|a| a.klass)
                    .and_then(|k| self.element(k as u32, Some(wire), t.index).ok());
                if tyname.is_none() {
                    for m in methods.iter() {
                        if m.rva == 0 || m.name == ".cctor" {
                            continue;
                        }
                        if let Ok(map) = self.sz.case_klasses(m.rva, case_off as i64) {
                            if let Some(&k) = map.get(&(num as i64)) {
                                tyname = self.element(k as u32, Some(wire), t.index).ok();
                                if tyname.is_some() {
                                    break;
                                }
                            }
                        }
                    }
                }
                // 没有任何 access 线索时不要猜类型：渲染成 Capy 风格的 unresolved 注释。
                let tyname = tyname.unwrap_or_else(|| {
                    if wires.is_empty() {
                        "?".to_string()
                    } else if wires.len() == 1 && wires.contains(&2) {
                        "string".to_string()
                    } else {
                        "bytes".to_string()
                    }
                });
                out.push(ProtoField {
                    name: ef.name.clone(),
                    offset: Some(obj_off),
                    number: Some(num),
                    label: String::new(),
                    ty: tyname,
                    oneof: Some(obj.name.clone()),
                    candidates: BTreeSet::from([num]),
                    factory: None,
                    type_index: obj.type_index,
                    owner: obj_off,
                    note: String::new(),
                    wires,
                });
            }
            paired.insert(obj.name.clone());
            paired.insert(case.name.clone());
        }

        let mut paired_by_codec: Option<HashMap<i64, u32>> = None;
        for f in fields.iter() {
            let Some(off) = f.offset else { continue };
            if self.is_bookkeeping(f)? {
                continue;
            }
            if paired.contains(&f.name) {
                continue;
            }
            let hits: Vec<&Access> = by_offset
                .get(&(off as i64))
                .map(|v| {
                    v.iter()
                        .copied()
                        .filter(|a| self.wire_fits(f.type_index, (a.tag & 7) as u8))
                        .collect()
                })
                .unwrap_or_default();
            let mut wires = BTreeSet::new();
            let mut numbers = BTreeSet::new();
            let mut factory = None;
            for a in &hits {
                wires.insert((a.tag & 7) as u8);
                numbers.insert(a.tag >> 3);
                if let Some(x) = a.factory {
                    factory = Some(x);
                }
            }
            // 虚拟化序列化器：实例字段没有 access，但 .cctor 的 codec 表能给出字段号
            // （Capy codec_owners）。只对泛型实例字段启用，避免误配。
            if numbers.is_empty()
                && !codecs.is_empty()
                && self
                    .safe_type(f.type_index)
                    .is_some_and(|ty| ty.kind == TYPE_GENERICINST)
            {
                if paired_by_codec.is_none() {
                    let offsets: HashSet<i64> = kind_at.keys().copied().collect();
                    paired_by_codec = Some(self.codec_owners(&methods, &codecs, &offsets)?);
                }
                if let Some(tag) = paired_by_codec.as_ref().and_then(|p| p.get(&(off as i64))).copied() {
                    numbers.insert(tag >> 3);
                    wires.insert((tag & 7) as u8);
                }
            }
            let mut pf = ProtoField {
                name: f.name.clone(),
                offset: Some(off),
                number: if numbers.len() == 1 {
                    numbers.iter().next().copied()
                } else {
                    None
                },
                label: String::new(),
                ty: String::new(),
                oneof: None,
                candidates: numbers.clone(),
                factory,
                type_index: f.type_index,
                owner: off,
                note: if hits.is_empty() {
                    "no tag".to_string()
                } else {
                    String::new()
                },
                wires: wires.clone(),
            };
            // 与 Capy 一致：wire 只在「恰好一个非 2 的 wire」时才可信，否则交给默认映射。
            let non2: Vec<u8> = wires.iter().copied().filter(|w| *w != 2).collect();
            let wire = if non2.len() == 1 { Some(non2[0]) } else { None };
            let (label, tyname) = self.proto_type(f.type_index, wire, t.index)?;
            pf.label = label;
            pf.ty = tyname;
            // 协议字段只能是消息/枚举/标量：无号的普通类字段（委托、运行时缓存对象）
            // 序列化器不会写它们，产物里直接略过。
            if pf.number.is_none() && (is_delegate_name(&pf.ty) || self.is_plain_class_field(f.type_index)) {
                continue;
            }
            if pf.number.is_some() {
                pf.note.clear();
            }
            if let Some(n) = pf.number {
                if !used_numbers.insert(n) {
                    pf.number = None;
                    pf.note = "duplicate tag".to_string();
                }
            }
            if pf.factory.is_none() {
                if let Some(n) = pf.number {
                    pf.factory = codecs
                        .values()
                        .find(|(tag, fac)| *tag >> 3 == n && fac.is_some())
                        .and_then(|(_, fac)| *fac);
                }
            }
            out.push(pf);
        }
        // 兜底：没有 access 的消息，字段号来自构造器里的常量（Capy numbers_from_constants）。
        let consts: BTreeSet<u32> = fields
            .iter()
            .filter(|f| f.is_literal())
            .filter(|f| matches!(self.safe_type(f.type_index), Some(ty) if ty.kind == TYPE_I4))
            .filter_map(|f| match self.md.constant(f.index, &self.defaults).ok().flatten() {
                Some(Json::Int(v)) if v > 0 => Some(v as u32),
                _ => None,
            })
            .collect();
        if !consts.is_empty() {
            let used: HashSet<u32> = out.iter().filter_map(|p| p.number).collect();
            let consts: BTreeSet<u32> = consts.into_iter().filter(|n| !used.contains(n)).collect();
            let open: Vec<usize> = out
                .iter()
                .enumerate()
                .filter(|(_, p)| p.number.is_none() && p.oneof.is_none())
                .map(|(i, _)| i)
                .collect();
            if !consts.is_empty() && !open.is_empty() {
                if open.len() == 1 && consts.len() == 1 {
                    out[open[0]].number = consts.iter().next().copied();
                } else {
                    for i in open {
                        out[i].candidates = consts.clone();
                    }
                }
            }
        }
        Ok(ProtoMsg {
            index,
            name: t.name.clone(),
            cmd_id,
            merge_from,
            write_to,
            fields: out,
            virtualized,
            parent: self.enum_parent(&t),
        })
    }

    /// 字段号由 codec 常量决定的实例字段（Capy `codec_owners`）：扫所有方法里的
    /// `mov reg, [this+static_off]`，把 codec 对应的 tag 归到最近一次字段访问的 offset 上。
    /// 字段类型是「非消息的普通类」：proto 无法表达，序列化器也不会写。
    fn is_plain_class_field(&self, type_index: u32) -> bool {
        let Some(ty) = self.safe_type(type_index) else {
            return false;
        };
        let index = ty.data as u32;
        ty.kind == TYPE_CLASS && !self.message_set.contains(&index) && !self.bytestrings.contains(&index)
    }
    fn codec_owners(
        &mut self,
        methods: &[Method],
        codecs: &HashMap<i64, (u32, Option<u32>)>,
        offsets: &HashSet<i64>,
    ) -> Result<HashMap<i64, u32>, String> {
        let skip_read = self.roles.get("read").cloned();
        let skip_write = self.roles.get("write").cloned();
        let known: HashSet<u32> = codecs.values().map(|(tag, _)| *tag).collect();
        let mut seen: HashMap<i64, HashSet<u32>> = HashMap::new();
        for m in methods {
            if m.rva == 0
                || m.name == ".cctor"
                || m.name == ".ctor"
                || Some(&m.name) == skip_read.as_ref()
                || Some(&m.name) == skip_write.as_ref()
            {
                continue;
            }
            if self
                .md
                .exe
                .read(m.rva, 1)
                .map(|b| b.first() == Some(&0xE9))
                .unwrap_or(false)
            {
                continue;
            }
            for a in self.sz.writes(m.rva, codecs)? {
                if a.source != "codec" {
                    continue;
                }
                let Some(off) = a.offset else { continue };
                if offsets.contains(&off) && known.contains(&a.tag) {
                    seen.entry(off).or_default().insert(a.tag);
                }
            }
        }
        let mut owners: HashMap<u32, usize> = HashMap::new();
        for tags in seen.values() {
            for tag in tags {
                *owners.entry(*tag).or_default() += 1;
            }
        }

        Ok(seen
            .into_iter()
            .filter_map(|(off, tags)| {
                if tags.len() != 1 {
                    return None;
                }
                let tag = *tags.iter().next().unwrap();
                (owners.get(&tag).copied() == Some(1)).then_some((off, tag))
            })
            .collect())
    }

    /// 嵌套枚举的最终归属消息：沿 declaring 链上溯，取最近的、属于 message 集合的外层类型。
    /// （`declaring` 直接给出的是 Il2CppType 索引，其 data 可能是一个非消息的中间嵌套类型。）
    fn enum_parent(&self, t: &TypeDef) -> Option<u32> {
        let mut decl = t.declaring;
        for _ in 0..16 {
            let d = decl?;
            let ty = self.md.il2cpp_type(d).ok()?;
            if !matches!(ty.kind, TYPE_CLASS | TYPE_VALUETYPE) {
                return None;
            }
            let idx = ty.data as u32;
            if self.message_set.contains(&idx) {
                return Some(idx);
            }
            decl = self.types.get(idx as usize).and_then(|t| t.declaring);
        }
        None
    }

    pub fn enums(&self) -> Result<Vec<ProtoEnum>, String> {
        let mut out = Vec::new();
        for t in self.types.iter() {
            if !self.is_enum(t) {
                continue;
            }
            let mut values = Vec::new();
            for f in self.md.fields(t)? {
                if f.name == "value__" {
                    continue;
                }
                if let Some(Json::Int(v)) = self.md.constant(f.index, &self.defaults)? {
                    values.push((f.name.clone(), v));
                }
            }
            if !values.is_empty() {
                out.push(ProtoEnum {
                    index: t.index,
                    name: t.name.clone(),
                    values,
                    parent: self.enum_parent(t),
                });
            }
        }
        Ok(out)
    }

    fn collect_enum(&self, index: u32, out: &mut BTreeSet<u32>) {
        let Some(ty) = self.safe_type(index) else { return };
        match ty.kind {
            TYPE_CLASS | TYPE_VALUETYPE => {
                let i = ty.data as u32;
                if (i as usize) < self.types.len() && self.is_enum(self.type_at(i)) {
                    out.insert(i);
                }
            }
            TYPE_SZARRAY => self.collect_enum(ty.data as u32, out),
            TYPE_GENERICINST => {
                if let Ok((_, args)) = self.md.generic_class(ty.data as u32) {
                    for a in args {
                        self.collect_enum(a.index, out);
                    }
                }
            }
            _ => {}
        }
    }

    /// 只保留被消息字段引用到的枚举（写进 proto 的那些）。
    pub fn referenced_enums(&self, msgs: &[ProtoMsg]) -> Result<Vec<ProtoEnum>, String> {
        let mut set = BTreeSet::new();
        for m in msgs {
            for f in &m.fields {
                self.collect_enum(f.type_index, &mut set);
            }
        }
        let all = self.enums()?;
        Ok(all.into_iter().filter(|e| set.contains(&e.index)).collect())
    }
}

/// 把运行时 proto 的字段号/类型/oneof 并进静态 schema（静态优先，补缺不回退）。
#[derive(Debug, Default, Clone, Copy)]
pub struct MergeStats {
    pub adopted: usize,
    pub retyped: usize,
    pub oneofs: usize,
    pub cases: usize,
}

/// 运行时 proto 里的类型名若不在静态消息集合里（典型是 ByteString 包装类），
/// 落回 bytes，避免最终 proto 出现未定义引用。
fn merged_ty(ty: &str, known: &HashSet<String>) -> String {
    const SCALARS: &[&str] = &[
        "bool", "int32", "sfixed32", "uint32", "fixed32", "int64", "sfixed64", "uint64", "fixed64", "float", "double",
        "string", "bytes",
    ];
    let bare = ty.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && !ty.contains('<');
    if bare && !SCALARS.contains(&ty) && !known.contains(ty) {
        return "bytes".to_string();
    }
    ty.to_string()
}

fn is_scalar_ty(ty: &str) -> bool {
    matches!(
        ty,
        "bool"
            | "int32"
            | "sfixed32"
            | "uint32"
            | "fixed32"
            | "int64"
            | "sfixed64"
            | "uint64"
            | "fixed64"
            | "float"
            | "double"
            | "string"
            | "bytes"
    )
}

/// 用同一 case 名在其他消息里已解析出的“形状”补 oneof 的未知类型：
/// - 标量：要求所有已知出现一致；
/// - 消息：要求本消息的嵌套消息里恰有一个类型的字段形状与之一致；
/// - 同族 oneof（case 名集合重叠 ≥2）里的同名 case：沿用其解析出的类型。
///   证据不唯一时保留 `"?"`，不做猜测。
pub fn infer_oneof_case_types(msgs: &mut [ProtoMsg]) {
    #[derive(Clone, PartialEq, Eq, Hash)]
    enum Sig {
        Scalar(String),
        Msg(Vec<String>),
    }

    let mut shapes: HashMap<String, Vec<String>> = HashMap::new();
    for message in msgs.iter() {
        shapes.insert(
            message.name.clone(),
            message.fields.iter().map(|field| field.ty.clone()).collect(),
        );
    }

    // 已解析的 oneof case：记录 名字 -> 形状（标量或消息字段序列）。
    let mut learned: HashMap<String, HashSet<Sig>> = HashMap::new();
    for message in msgs.iter() {
        for field in &message.fields {
            if field.oneof.is_none() || field.ty == "?" {
                continue;
            }
            let signature = if is_scalar_ty(&field.ty) {
                Sig::Scalar(field.ty.clone())
            } else if let Some(shape) = shapes.get(&field.ty) {
                Sig::Msg(shape.clone())
            } else {
                continue;
            };
            learned.entry(field.name.clone()).or_default().insert(signature);
        }
    }

    let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
    for (index, message) in msgs.iter().enumerate() {
        if let Some(parent) = message.parent {
            children.entry(parent).or_default().push(index);
        }
    }

    // 同一个 oneof 在不同消息里可能换了组名、甚至把两个组的类型对调（NCEDGBOLGAO 就是
    // 这种情况），所以按“组内 case 名集合的重叠”匹配已解析组，而不是按组名。
    let mut resolved_groups: Vec<(HashSet<String>, HashMap<String, String>, Option<u32>)> = Vec::new();
    for message in msgs.iter() {
        let mut by_group: HashMap<&str, (HashSet<String>, HashMap<String, String>, Option<u32>)> = HashMap::new();
        for field in &message.fields {
            let Some(group) = field.oneof.as_deref() else {
                continue;
            };
            let entry = by_group.entry(group).or_default();
            let key = lower_snake(&field.name);
            entry.0.insert(key.clone());
            if entry.2.is_none() {
                entry.2 = field.offset;
            }
            if field.ty != "?" {
                entry.1.entry(key).or_insert_with(|| field.ty.clone());
            }
        }
        for (_, group) in by_group {
            if !group.1.is_empty() {
                resolved_groups.push(group);
            }
        }
    }
    for index in 0..msgs.len() {
        let unknown: Vec<usize> = msgs[index]
            .fields
            .iter()
            .enumerate()
            .filter(|(_, field)| field.oneof.is_some() && field.ty == "?")
            .map(|(field_index, _)| field_index)
            .collect();
        if unknown.is_empty() {
            continue;
        }
        let candidates: Vec<(String, Vec<String>)> = children
            .get(&msgs[index].index)
            .map(|list| {
                list.iter()
                    .map(|&child| {
                        let message = &msgs[child];
                        (
                            message.name.clone(),
                            shapes.get(&message.name).cloned().unwrap_or_default(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        for field_index in unknown {
            let name = msgs[index].fields[field_index].name.clone();
            let group = msgs[index].fields[field_index].oneof.clone().unwrap_or_default();
            if let Some(signatures) = learned.get(&name) {
                if signatures.len() == 1 {
                    let signature = signatures.iter().next().cloned().expect("one signature");
                    match signature {
                        Sig::Scalar(ty) => msgs[index].fields[field_index].ty = ty,
                        Sig::Msg(shape) => {
                            let hits: Vec<&str> = candidates
                                .iter()
                                .filter(|(_, candidate_shape)| *candidate_shape == shape)
                                .map(|(name, _)| name.as_str())
                                .collect();
                            if hits.len() == 1 {
                                msgs[index].fields[field_index].ty = hits[0].to_string();
                            }
                        }
                    }
                }
            }
            if msgs[index].fields[field_index].ty != "?" {
                continue;
            }
            let ours: HashSet<String> = msgs[index]
                .fields
                .iter()
                .filter(|f| f.oneof.as_deref() == Some(group.as_str()))
                .map(|f| lower_snake(&f.name))
                .collect();
            let key = lower_snake(&name);
            let our_offset = msgs[index]
                .fields
                .iter()
                .filter(|f| f.oneof.as_deref() == Some(group.as_str()))
                .find_map(|f| f.offset);
            let mut best: Option<(usize, u8, &HashMap<String, String>)> = None;
            let mut ties: Vec<&HashMap<String, String>> = Vec::new();
            for (names, types, offset) in &resolved_groups {
                let overlap = names.intersection(&ours).count();
                if overlap < 2 {
                    continue;
                }
                let same_offset = u8::from(our_offset.is_some() && *offset == our_offset);
                match best {
                    None => best = Some((overlap, same_offset, types)),
                    Some((score, off, _)) if (overlap, same_offset) > (score, off) => {
                        best = Some((overlap, same_offset, types));
                        ties.clear();
                    }
                    Some((score, off, _)) if (overlap, same_offset) == (score, off) => ties.push(types),
                    _ => {}
                }
            }
            let chosen = best.and_then(|(_, _, types)| {
                let ty = types.get(&key)?;
                let agree = ties.iter().filter_map(|other| other.get(&key)).all(|other| other == ty);
                agree.then(|| ty.clone())
            });
            if let Some(ty) = chosen {
                if shapes.contains_key(&ty) || is_scalar_ty(&ty) {
                    msgs[index].fields[field_index].ty = ty;
                }
            }
        }
    }
}

pub fn merge_runtime(
    msgs: &mut [ProtoMsg],
    rt: &crate::runtime_proto::RuntimeProto,
    extra_types: &HashSet<String>,
) -> MergeStats {
    let mut known: HashSet<String> = msgs.iter().map(|m| m.name.clone()).collect();
    known.extend(extra_types.iter().cloned());
    let mut stats = MergeStats::default();
    for m in msgs.iter_mut() {
        let mut used: HashSet<u32> = m.fields.iter().filter_map(|f| f.number).collect();
        for f in m.fields.iter_mut() {
            if f.number.is_none() {
                if let Some(rf) = rt.field_by_name(&m.name, &f.name) {
                    if used.insert(rf.number) {
                        f.number = Some(rf.number);
                        f.ty = merged_ty(&rf.ty, &known);
                        f.note.clear();
                        stats.adopted += 1;
                    }
                }
            } else if f.ty == "bytes" || f.ty == "?" {
                let Some(n) = f.number else { continue };
                if let Some(rf) = rt.field_by_number(&m.name, n) {
                    if rf.ty != "bytes" && (known.contains(&rf.ty) || is_scalar_ty(&rf.ty)) {
                        f.ty = merged_ty(&rf.ty, &known);
                        stats.retyped += 1;
                    }
                }
            }
        }
        // oneof 结构：静态只留了一个无号的存储字段，运行时那边是完整 oneof 块。
        // 把 case 列表搬过来，去掉存储占位；静态已经识别出的 oneof 不重复搬。
        let Some(rt_msg) = rt.msgs.get(&m.name) else {
            continue;
        };
        for ro in &rt_msg.oneofs {
            if ro.name.is_empty() || ro.cases.is_empty() {
                continue;
            }
            if m.fields.iter().any(|f| f.oneof.as_deref() == Some(ro.name.as_str())) {
                continue;
            }
            let Some(storage) = m.fields.iter().position(|f| f.oneof.is_none() && f.name == ro.name) else {
                continue;
            };
            let offset = m.fields[storage].offset;
            let mut variants = Vec::new();
            for case in &ro.cases {
                if case.number == 0 || used.contains(&case.number) {
                    continue;
                }
                used.insert(case.number);
                variants.push(ProtoField {
                    name: lower_snake(&case.name),
                    offset,
                    number: Some(case.number),
                    label: String::new(),
                    ty: merged_ty(&case.ty, &known),
                    oneof: Some(ro.name.clone()),
                    candidates: BTreeSet::from([case.number]),
                    factory: None,
                    type_index: m.fields[storage].type_index,
                    owner: offset.unwrap_or(0),
                    note: String::new(),
                    wires: BTreeSet::from([2u8]),
                });
            }
            if variants.is_empty() {
                continue;
            }
            m.fields.remove(storage);
            stats.oneofs += 1;
            stats.cases += variants.len();
            m.fields.extend(variants);
        }
    }
    stats
}

/// 渲染成项目现有的 dump.proto 文本格式（字段按元数据顺序、无 tag 的字段写注释）。
/// 枚举值命名沿用上游的 `upper_snake`（驼峰/缩写/数字边界插下划线再转大写），
/// 配合 `<枚举名>_` 前缀，与 Capy 输出一致。
fn upper_snake(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::with_capacity(name.len() + 8);
    for (i, &c) in chars.iter().enumerate() {
        if i > 0 {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            let boundary = (prev.is_ascii_lowercase() || prev.is_ascii_digit()) && c.is_ascii_uppercase()
                || prev.is_ascii_uppercase() && c.is_ascii_uppercase() && next_lower
                || prev.is_ascii_alphabetic() && c.is_ascii_digit();
            if boundary {
                out.push('_');
            }
        }
        out.push(c.to_ascii_uppercase());
    }
    out
}

/// oneof case 名沿用 Capy 的 `lower_snake`（与枚举值同一套边界规则）。
fn lower_snake(name: &str) -> String {
    upper_snake(name).to_lowercase()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// 按完整标识符替换（避免 `EMy` 命中 `EMyX`）。
fn replace_ident(text: &str, from: &str, to: &str) -> Option<String> {
    if from.is_empty() || !text.contains(from) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut changed = false;
    while i < text.len() {
        if text[i..].starts_with(from) {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let end = i + from.len();
            let after_ok = end == text.len() || !is_ident_byte(bytes[end]);
            if before_ok && after_ok {
                out.push_str(to);
                i = end;
                changed = true;
                continue;
            }
        }
        let ch = text[i..].chars().next().expect("char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    changed.then_some(out)
}

/// 渲染上下文：顶层/嵌套消息、嵌套枚举的归属与限定名。
struct MsgRender<'a> {
    parents: HashMap<u32, Option<u32>>,
    /// 消息索引 -> 渲染缩进层级。
    depth: HashMap<u32, usize>,
    nested_msgs: HashMap<u32, Vec<&'a ProtoMsg>>,
    nested_ids: HashSet<u32>,
    msg_scoped: HashMap<&'a str, (u32, String)>,
    nested_enums: HashMap<u32, Vec<&'a ProtoEnum>>,
    enum_ids: HashSet<u32>,
    enum_scoped: HashMap<&'a str, (u32, String)>,
}

impl<'a> MsgRender<'a> {
    fn new(msgs: &'a [ProtoMsg], enums: &'a [ProtoEnum]) -> Self {
        let names: HashMap<u32, String> = msgs.iter().map(|m| (m.index, m.name.clone())).collect();
        let parents: HashMap<u32, Option<u32>> = msgs.iter().map(|m| (m.index, m.parent)).collect();
        let mut leaf_counts: HashMap<&str, usize> = HashMap::new();
        for m in msgs {
            *leaf_counts.entry(m.name.as_str()).or_default() += 1;
        }
        let enum_name_set: HashSet<&str> = enums.iter().map(|e| e.name.as_str()).collect();

        let mut eligible: HashSet<u32> = HashSet::new();
        for m in msgs {
            let Some(p) = m.parent else { continue };
            if !names.contains_key(&p) || leaf_counts[m.name.as_str()] != 1 || enum_name_set.contains(m.name.as_str()) {
                continue;
            }
            eligible.insert(m.index);
        }

        let mut quals: HashMap<u32, String> = HashMap::new();
        let mut depth: HashMap<u32, usize> = HashMap::new();
        let mut nested_msgs: HashMap<u32, Vec<&'a ProtoMsg>> = HashMap::new();
        let mut nested_ids: HashSet<u32> = HashSet::new();
        let mut msg_scoped: HashMap<&'a str, (u32, String)> = HashMap::new();
        for m in msgs {
            if !eligible.contains(&m.index) {
                continue;
            }
            let mut chain = vec![m.index];
            let mut cur = m.parent;
            let mut guard = 0usize;
            while let Some(p) = cur {
                guard += 1;
                if guard > 16 || !names.contains_key(&p) {
                    chain.clear();
                    break;
                }
                chain.push(p);
                if eligible.contains(&p) {
                    cur = parents.get(&p).copied().flatten();
                } else {
                    break;
                }
            }
            if chain.is_empty() || chain.len() > 8 {
                continue;
            }
            let mut path = String::new();
            for &idx in chain.iter().rev() {
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(&names[&idx]);
            }
            depth.insert(m.index, chain.len() - 1);
            quals.insert(m.index, path.clone());
            nested_ids.insert(m.index);
            msg_scoped.insert(m.name.as_str(), (m.parent.unwrap(), path));
        }
        for m in msgs {
            if nested_ids.contains(&m.index) {
                if let Some(p) = m.parent {
                    nested_msgs.entry(p).or_default().push(m);
                }
            }
        }

        let mut enum_leaf: HashMap<&str, usize> = HashMap::new();
        for e in enums {
            *enum_leaf.entry(e.name.as_str()).or_default() += 1;
        }
        let msg_name_set: HashSet<&str> = msgs.iter().map(|m| m.name.as_str()).collect();
        let mut nested_enums: HashMap<u32, Vec<&'a ProtoEnum>> = HashMap::new();
        let mut enum_ids: HashSet<u32> = HashSet::new();
        let mut enum_scoped: HashMap<&'a str, (u32, String)> = HashMap::new();
        for e in enums {
            let Some(p) = e.parent else { continue };
            if !names.contains_key(&p) || enum_leaf[e.name.as_str()] != 1 || msg_name_set.contains(e.name.as_str()) {
                continue;
            }
            let parent_qual = quals.get(&p).cloned().unwrap_or_else(|| names[&p].clone());
            nested_enums.entry(p).or_default().push(e);
            enum_scoped.insert(e.name.as_str(), (p, format!("{parent_qual}.{}", e.name)));
            enum_ids.insert(e.index);
        }

        Self {
            parents,
            depth,
            nested_msgs,
            nested_ids,
            msg_scoped,
            nested_enums,
            enum_ids,
            enum_scoped,
        }
    }

    /// `cur` 是否位于 `anc` 的词法作用域内（含自身）。
    fn within(&self, mut cur: u32, anc: u32) -> bool {
        for _ in 0..16 {
            if cur == anc {
                return true;
            }
            match self.parents.get(&cur).copied().flatten() {
                Some(p) => cur = p,
                None => return false,
            }
        }
        false
    }

    /// 跨消息引用嵌套类型时补前缀；在所属消息内部保留叶子名。
    fn qualify(&self, ty: &str, msg: u32) -> String {
        let mut cur = ty.to_string();
        for (leaf, (p, q)) in self.msg_scoped.iter() {
            if self.within(msg, *p) {
                continue;
            }
            if let Some(next) = replace_ident(&cur, leaf, q) {
                cur = next;
            }
        }
        for (leaf, (p, q)) in self.enum_scoped.iter() {
            if self.within(msg, *p) {
                continue;
            }
            if let Some(next) = replace_ident(&cur, leaf, q) {
                cur = next;
            }
        }
        cur
    }

    fn write_msg(&self, out: &mut String, m: &ProtoMsg) {
        let depth = *self.depth.get(&m.index).unwrap_or(&0);
        let ind = "\t".repeat(depth);
        let ind1 = format!("{ind}\t");
        let ind2 = format!("{ind}\t\t");
        let cmd = m.cmd_id.map(|c| c.to_string()).unwrap_or_else(|| "-".into());
        let merge = if m.merge_from == 0 {
            "-".to_string()
        } else {
            format!("0x{:X}", m.merge_from)
        };
        let write = if m.write_to == 0 {
            "-".to_string()
        } else {
            format!("0x{:X}", m.write_to)
        };
        out.push_str(&format!(
            "{ind}// CmdId: {cmd} | MergeFrom: {merge} | WriteTo: {write}\n"
        ));
        out.push_str(&format!("{ind}message {} {{\n", m.name));

        if let Some(list) = self.nested_enums.get(&m.index) {
            out.push_str(&format!("{ind1}// Nested Enums\n"));
            let mut list = list.clone();
            list.sort_by(|a, b| a.name.cmp(&b.name));
            for e in list {
                out.push_str(&format!("{ind1}enum {} {{\n", e.name));
                for (name, value) in &e.values {
                    out.push_str(&format!("{ind2}{}_{} = {};\n", e.name, upper_snake(name), value));
                }
                out.push_str(&format!("{ind1}}}\n"));
            }
        }
        if let Some(list) = self.nested_msgs.get(&m.index) {
            out.push_str(&format!("{ind1}// Nested Messages\n"));
            let mut list = list.clone();
            list.sort_by(|a, b| a.name.cmp(&b.name));
            for child in list {
                self.write_msg(out, child);
            }
        }
        if m.fields.iter().any(|f| f.oneof.is_none()) {
            out.push_str(&format!("{ind1}// Fields\n"));
        }
        for f in m.fields.iter().filter(|f| f.oneof.is_none()) {
            match (f.number, f.offset) {
                (Some(n), Some(off)) => {
                    let t = if f.label.is_empty() {
                        f.ty.clone()
                    } else {
                        format!("{} {}", f.label, f.ty)
                    };
                    let t = self.qualify(&t, m.index);
                    out.push_str(&format!("{ind1}{} {} = {}; // Offset: 0x{:X}\n", t, f.name, n, off));
                }
                (_, off) => {
                    let off = off.map(|o| format!("0x{o:X}")).unwrap_or_else(|| "-".into());
                    out.push_str(&format!(
                        "{ind1}// !! no tag for {} ({})  // Offset: {}\n",
                        f.name, f.ty, off
                    ));
                }
            }
        }
        let mut seen: Vec<&str> = Vec::new();
        for f in m.fields.iter() {
            if let Some(g) = f.oneof.as_deref() {
                if !seen.contains(&g) {
                    seen.push(g);
                }
            }
        }
        for g in seen {
            let group: Vec<&ProtoField> = m.fields.iter().filter(|f| f.oneof.as_deref() == Some(g)).collect();
            if group.iter().all(|f| f.ty == "?") {
                for f in group {
                    out.push_str(&format!(
                        "{ind1}// unresolved (oneof {}, type unknown): {} = {};\n",
                        g,
                        lower_snake(&f.name),
                        f.number.unwrap_or(0)
                    ));
                }
                continue;
            }
            out.push_str(&format!("{ind1}oneof {} {{\n", g));
            for f in group {
                let n = f.number.unwrap_or(0);
                let off = f.offset.map(|o| format!("0x{o:X}")).unwrap_or_else(|| "-".into());
                if f.ty == "?" {
                    out.push_str(&format!(
                        "{ind2}// unresolved (oneof {}, type unknown): {} = {};\n",
                        g,
                        lower_snake(&f.name),
                        n
                    ));
                    continue;
                }
                out.push_str(&format!(
                    "{ind2}{} {} = {}; // Offset: {}\n",
                    self.qualify(&f.ty, m.index),
                    lower_snake(&f.name),
                    n,
                    off
                ));
            }
            out.push_str(&format!("{ind1}}}\n"));
        }
        out.push_str(&format!("{ind}}}\n\n"));
    }
}

pub fn render(msgs: &[ProtoMsg], enums: &[ProtoEnum], version: &str, date: &str) -> String {
    let ctx = MsgRender::new(msgs, enums);
    let mut items: Vec<(&str, u8, usize)> = Vec::new();
    for (i, m) in msgs.iter().enumerate() {
        if !ctx.nested_ids.contains(&m.index) {
            items.push((m.name.as_str(), 0, i));
        }
    }
    for (i, e) in enums.iter().enumerate() {
        if !ctx.enum_ids.contains(&e.index) {
            items.push((e.name.as_str(), 1, i));
        }
    }
    items.sort_by(|a, b| a.0.cmp(b.0));

    let mut s = String::new();
    s.push_str(&format!("// Generated by Sseilinbu on {date}\n"));
    s.push_str(&format!("// game version: {version}\n"));
    s.push_str("// source: static metadata + serializer code\n\n");
    s.push_str("syntax = \"proto3\";\n\n");
    for (_, kind, i) in items {
        if kind == 0 {
            ctx.write_msg(&mut s, &msgs[i]);
        } else {
            let e = &enums[i];
            s.push_str(&format!("enum {} {{\n", e.name));
            for (name, value) in &e.values {
                s.push_str(&format!("\t{}_{} = {};\n", e.name, upper_snake(name), value));
            }
            s.push_str("}\n\n");
        }
    }
    s
}
/// 委托不是可序列化字段（与 emit 端过滤保持一致）。
fn is_delegate_name(name: &str) -> bool {
    matches!(name, "System.Action" | "System.Delegate" | "System.MulticastDelegate")
        || name.starts_with("System.Action`")
        || name.starts_with("System.Delegate`")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, ty: &str, oneof: Option<&str>) -> ProtoField {
        ProtoField {
            name: name.to_string(),
            ty: ty.to_string(),
            oneof: oneof.map(str::to_string),
            ..ProtoField::default()
        }
    }

    fn message(index: u32, name: &str, parent: Option<u32>, fields: Vec<ProtoField>) -> ProtoMsg {
        ProtoMsg {
            index,
            name: name.to_string(),
            cmd_id: None,
            merge_from: 0,
            write_to: 0,
            fields,
            virtualized: false,
            parent,
        }
    }

    #[test]
    fn fills_scalar_case_from_other_messages() {
        let mut msgs = vec![
            message(1, "A", None, vec![field("Text", "string", Some("o"))]),
            message(2, "B", None, vec![field("Text", "?", Some("o"))]),
        ];
        infer_oneof_case_types(&mut msgs);
        assert_eq!(msgs[1].fields[0].ty, "string");
    }

    #[test]
    fn fills_message_case_from_nested_shape() {
        let mut msgs = vec![
            // 已解析的同名 case：Share -> F，而 F 的形状是 [bytes]
            message(1, "F", None, vec![field("X", "bytes", None)]),
            message(2, "A", None, vec![field("Share", "F", Some("o"))]),
            // 待补的消息：嵌套消息 B 的形状与 F 相同
            message(3, "B", Some(4), vec![field("Y", "bytes", None)]),
            message(4, "C", None, vec![field("Share", "?", Some("o"))]),
        ];
        infer_oneof_case_types(&mut msgs);
        assert_eq!(msgs[3].fields[0].ty, "B");
    }

    #[test]
    fn fills_case_from_same_oneof_family() {
        let mut msgs = vec![
            message(1, "Brief", None, vec![field("Z", "uint32", None)]),
            message(2, "Record", None, vec![field("Z", "uint32", None)]),
            // 已解析：组 StorageA 里同时有 Brief / Record 两个 case
            message(
                3,
                "A",
                None,
                vec![
                    field("MusicBriefInfo", "Brief", Some("StorageA")),
                    field("MusicRecord", "Record", Some("StorageA")),
                ],
            ),
            // 待补：换了组名（StorageB），case 名集合相同
            message(
                4,
                "B",
                None,
                vec![
                    field("MusicBriefInfo", "?", Some("StorageB")),
                    field("MusicRecord", "?", Some("StorageB")),
                ],
            ),
        ];
        infer_oneof_case_types(&mut msgs);
        assert_eq!(msgs[3].fields[0].ty, "Brief");
        assert_eq!(msgs[3].fields[1].ty, "Record");
    }

    #[test]
    fn ignores_conflicting_group_types() {
        let mut msgs = vec![
            message(1, "R1", None, vec![]),
            message(2, "R2", None, vec![]),
            message(3, "A", None, vec![field("Item", "R1", Some("G"))]),
            message(4, "B", None, vec![field("Item", "R2", Some("G"))]),
            message(5, "C", None, vec![field("Item", "?", Some("G"))]),
        ];
        infer_oneof_case_types(&mut msgs);
        assert_eq!(msgs[4].fields[0].ty, "?");
    }
}
