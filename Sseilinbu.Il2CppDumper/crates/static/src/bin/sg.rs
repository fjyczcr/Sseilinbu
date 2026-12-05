//! `sg`：sseilinbu_il2cpp_static 的调试/验证入口。
//!
//! 用法：
//!   sg meta --game <游戏目录> --keys <keys.json>
//!   sg meta --exe <exe> --global <global-metadata.dat> --startup <startup-metadata.dat> --keys <json>

use sseilinbu_il2cpp_static::keys::Keys;
use sseilinbu_il2cpp_static::metadata::Metadata;
use std::path::{Path, PathBuf};

fn main() {
    if let Err(e) = run() {
        eprintln!("错误: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().ok_or_else(usage)?;
    match cmd.as_str() {
        "meta" => meta(args.collect()),
        "disasm" => disasm(args.collect()),
        "sym" => sym(args.collect()),
        "serialize" => serialize(args.collect()),
        "schema" => schema(args.collect()),
        "proto" => proto(args.collect()),
        "keys" => keys(args.collect()),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(format!("未知命令 {other}\n{}", usage())),
    }
}

fn usage() -> String {
    "用法:\n  sg meta --game <目录> --keys <keys.json> [--json <输出>]\n  sg meta --exe <exe> --global <dat> --startup <dat> --keys <json>\n  sg disasm --game <目录> --rva <hex> [--count N]\n  sg disasm --exe <exe> --rva <hex> [--count N]\n  sg sym --game <目录> --rva <hex> [--reg rcx=field] [--count N]\n  sg serialize --game <目录> --rva <hex>\n  sg schema --game <目录> --keys <keys.json> [--count N]\n  sg proto --game <目录> --keys <keys.json> --out <file>\n  sg keys --game <目录> [--out <keys.json>]\n  sg keys --exe <exe> --global <dat> --startup <dat> [--out <keys.json>]".into()
}

struct Opts {
    game: Option<PathBuf>,
    exe: Option<PathBuf>,
    global: Option<PathBuf>,
    startup: Option<PathBuf>,
    keys: Option<PathBuf>,
    json: Option<PathBuf>,
    merge: Option<PathBuf>,
    rva: Option<u32>,
    count: usize,
    regs: Vec<String>,
}

fn parse_opts(args: Vec<String>) -> Result<Opts, String> {
    let mut o = Opts {
        game: None,
        exe: None,
        global: None,
        startup: None,
        keys: None,
        json: None,
        merge: None,
        rva: None,
        count: 20,
        regs: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let k = &args[i];
        let v = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("{k} 缺少参数"))
        };
        match k.as_str() {
            "--game" => o.game = Some(PathBuf::from(v(&mut i)?)),
            "--exe" => o.exe = Some(PathBuf::from(v(&mut i)?)),
            "--global" => o.global = Some(PathBuf::from(v(&mut i)?)),
            "--startup" => o.startup = Some(PathBuf::from(v(&mut i)?)),
            "--keys" => o.keys = Some(PathBuf::from(v(&mut i)?)),
            "--json" => o.json = Some(PathBuf::from(v(&mut i)?)),
            "--out" => o.json = Some(PathBuf::from(v(&mut i)?)),
            "--merge" => o.merge = Some(PathBuf::from(v(&mut i)?)),
            "--reg" => o.regs.push(v(&mut i)?),
            "--rva" => {
                let s = v(&mut i)?;
                let t = s.trim_start_matches("0x").trim_start_matches("0X");
                o.rva = Some(u32::from_str_radix(t, 16).map_err(|_| format!("坏 RVA: {s}"))?);
            }
            "--count" => {
                let s = v(&mut i)?;
                o.count = s.parse().map_err(|_| format!("坏 count: {s}"))?;
            }
            other => return Err(format!("未知参数 {other}")),
        }
        i += 1;
    }
    Ok(o)
}

fn layout_from_game(dir: &Path) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    sseilinbu_il2cpp_static::game::layout(dir)
}

fn meta(args: Vec<String>) -> Result<(), String> {
    let o = parse_opts(args)?;
    let (exe, global, startup) = if let Some(game) = &o.game {
        layout_from_game(game)?
    } else {
        (
            o.exe.clone().ok_or("缺少 --game 或 --exe")?,
            o.global.clone().ok_or("缺少 --global")?,
            o.startup.clone().ok_or("缺少 --startup")?,
        )
    };
    let keys_path = o.keys.as_ref().ok_or("缺少 --keys")?;
    let keys = Keys::load(keys_path)?;
    let md = Metadata::open(&exe, &global, &startup, keys)?;
    println!("exe:      {}", exe.display());
    println!("version:  {}", md.exe.version());
    println!("keys:     {} ({})", keys_path.display(), md.keys.build());

    let images = md.images()?;
    println!("images:   {}", images.len());
    for img in images.iter().take(5) {
        println!(
            "  [{}] {:40} types {:>6}..{:<6} ({})",
            img.index,
            img.name,
            img.type_start,
            img.type_start + img.type_count,
            img.type_count
        );
    }
    let types = md.types()?;
    println!("types:    {}", types.len());
    let mut fields = 0u64;
    let mut methods = 0u64;
    let mut props = 0u64;
    let mut max_type = 0usize;
    for (i, t) in types.iter().enumerate() {
        fields += t.field_count as u64;
        methods += t.method_count as u64;
        props += t.property_count as u64;
        if !t.name.is_empty() {
            max_type = i;
        }
    }
    println!("members:  fields {fields}, methods {methods}, properties {props}");
    // 抽样：最外层命名空间名 / 名字长度分布
    let mut named = 0usize;
    let mut ns = 0usize;
    for t in types.iter() {
        if !t.name.is_empty() {
            named += 1;
        }
        if !t.namespace.is_empty() {
            ns += 1;
        }
    }
    println!("named:    {named} (non-empty namespace {ns})");
    let nested_decl = types.iter().filter(|t| t.declaring.is_some()).count();
    let nested_ok = types.iter().filter(|t| !t.nested.is_empty()).count();
    println!("nested:   {nested_decl} with declaring, {nested_ok} outer types with children");
    for t in types.iter().filter(|t| t.declaring.is_some()).take(3) {
        let d = t.declaring.unwrap();
        match md.il2cpp_type(d) {
            Ok(ty) => println!(
                "  decl sample type[{}] declaring={d} -> kind={:#x} data={:#x}",
                t.index, ty.kind, ty.data
            ),
            Err(e) => println!("  decl sample type[{}] declaring={d} -> err {e}", t.index),
        }
    }
    // 属性无访问器的数量：dump.cs 侧会过滤掉 getter/setter 都为空的属性
    let mut no_accessor = 0usize;
    for t in types.iter() {
        for p in md.properties(t)?.iter() {
            if p.get.is_none() && p.set.is_none() {
                no_accessor += 1;
            }
        }
    }
    println!("props:    {props} total, {no_accessor} without accessor");

    for idx in [0usize, 1, 2, types.len() / 2, types.len() - 1] {
        let t = &types[idx];
        println!(
            "  type[{idx}] image={} ns={:?} name={:?} fields={}@{} methods={}@{}",
            t.image, t.namespace, t.name, t.field_count, t.field_start, t.method_count, t.method_start
        );
    }
    let _ = max_type;

    // 自检：image 的 type 区间应连续铺满 0..types.len()
    let mut covered = vec![false; types.len()];
    let mut gaps = 0usize;
    for img in images.iter() {
        for t in img.type_start..img.type_start + img.type_count {
            if let Some(slot) = covered.get_mut(t as usize) {
                *slot = true;
            }
        }
    }
    for c in &covered {
        if !c {
            gaps += 1;
        }
    }
    println!("coverage: {} types covered, {gaps} gaps", covered.len() - gaps);

    // 抽样一个类型的字段/方法，确认列解码正确
    if let Some(t) = types.iter().find(|t| t.name == "Object" && t.namespace == "System") {
        println!("sample: System.Object fields={}", t.field_count);
        for f in md.fields(t)?.iter().take(4) {
            println!(
                "  field {} name={:?} type_index={} offset={:?} attrs={:#x}",
                f.index, f.name, f.type_index, f.offset, f.attrs
            );
        }
    }

    if let Some(path) = &o.json {
        let mut text = String::new();
        for (i, t) in types.iter().enumerate() {
            let mut d = -1i64;
            if let Some(decl) = t.declaring {
                if let Ok(ty) = md.il2cpp_type(decl) {
                    if matches!(ty.kind, 0x11 | 0x12) && (ty.data as usize) < types.len() {
                        d = ty.data as i64;
                    }
                }
            }
            text.push_str(&format!("{i}\t{}\t{}\t{}\t{d}\n", t.image, t.namespace, t.name));
        }
        std::fs::write(path, text).map_err(|e| format!("写 {} 失败: {e}", path.display()))?;
        println!("wrote {}", path.display());
    }
    Ok(())
}

fn serialize(args: Vec<String>) -> Result<(), String> {
    let o = parse_opts(args)?;
    let exe = match &o.game {
        Some(game) => layout_from_game(game)?.0,
        None => o.exe.clone().ok_or("缺少 --game 或 --exe")?,
    };
    let rva = o.rva.ok_or("缺少 --rva")?;
    let bin = sseilinbu_il2cpp_static::binary::Binary::load(&exe)?;
    let funcs = bin.funcs()?.clone();
    let mut ser = sseilinbu_il2cpp_static::serializers::Serializers::new(&bin, funcs, |_| None)?;
    let reads = ser.reads(rva)?;
    println!("reads:  {} accesses", reads.len());
    for a in &reads {
        println!(
            "  tag={:<7} field={:<6} wire={} offset={:?} klass={:?}",
            a.tag,
            a.tag >> 3,
            a.tag & 7,
            a.offset,
            a.klass
        );
    }
    let writes = ser.writes(rva, &std::collections::HashMap::new())?;
    println!("writes: {} accesses", writes.len());
    for a in &writes {
        println!(
            "  tag={:<7} field={:<6} wire={} offset={:?} alt={:?} klass={:?}",
            a.tag,
            a.tag >> 3,
            a.tag & 7,
            a.offset,
            a.alternative,
            a.klass
        );
    }
    Ok(())
}

/// 反汇编 exe 中某个 RVA 处的一段代码，用于与 Python capstone 逐条比对。
fn disasm(args: Vec<String>) -> Result<(), String> {
    let o = parse_opts(args)?;
    let exe = match &o.game {
        Some(game) => layout_from_game(game)?.0,
        None => o.exe.clone().ok_or("缺少 --game 或 --exe")?,
    };
    let rva = o.rva.ok_or("缺少 --rva")?;
    let pe = sseilinbu_il2cpp_static::pe::Pe::load(&exe)?;
    let count = o.count.max(1);
    let want = count.saturating_mul(15).saturating_add(32);
    let bytes = pe.read(rva, want)?.to_vec();
    let d = sseilinbu_il2cpp_static::disasm::Disassembler::new()?;
    let insns = d.disasm(&bytes, pe.imagebase + rva as u64, count)?;
    for ins in insns {
        let hex: Vec<String> = ins.bytes.iter().map(|b| format!("{b:02x}")).collect();
        println!("{:>12x}  {:<52} ; {}", ins.address, ins.text(), hex.join(" "));
    }
    Ok(())
}

/// 符号执行某个函数起点，打印寄存器表达式与关键事件（用于与原型 x86sym 对照）。
fn sym(args: Vec<String>) -> Result<(), String> {
    let o = parse_opts(args)?;
    let exe = match &o.game {
        Some(game) => layout_from_game(game)?.0,
        None => o.exe.clone().ok_or("缺少 --game 或 --exe")?,
    };
    let rva = o.rva.ok_or("缺少 --rva")?;
    let bin = sseilinbu_il2cpp_static::binary::Binary::load(&exe)?;
    let mach = sseilinbu_il2cpp_static::x86sym::Machine::new(&bin)?;
    let mut regs = std::collections::HashMap::new();
    for spec in &o.regs {
        let (k, v) = spec
            .split_once('=')
            .ok_or_else(|| format!("坏 --reg {spec}（应为 name=expr）"))?;
        let e = if let Some(t) = v.strip_prefix("0x") {
            sseilinbu_il2cpp_static::x86sym::const_expr(u64::from_str_radix(t, 16).map_err(|_| format!("坏常量 {v}"))?)
        } else if let Ok(n) = v.parse::<u64>() {
            sseilinbu_il2cpp_static::x86sym::const_expr(n)
        } else {
            sseilinbu_il2cpp_static::x86sym::sym(v)
        };
        regs.insert(k.to_string(), e);
    }
    let st = mach.run(rva, regs, o.count.max(1), &std::collections::HashMap::new(), None)?;
    for r in ["rax", "rcx", "rdx", "r8", "r9"] {
        println!("{r:>3} = {}", sseilinbu_il2cpp_static::x86sym::render(&st.get(r)));
    }
    for ev in &st.events {
        match ev.kind {
            "store" => println!(
                "  store[{}] = {}",
                sseilinbu_il2cpp_static::x86sym::render(ev.address.as_ref().unwrap()),
                sseilinbu_il2cpp_static::x86sym::render(ev.value.as_ref().unwrap())
            ),
            "ret" => println!(
                "  ret {}",
                ev.value
                    .as_ref()
                    .map(sseilinbu_il2cpp_static::x86sym::render)
                    .unwrap_or_default()
            ),
            "call" => println!(
                "  call {}",
                ev.target
                    .as_ref()
                    .map(sseilinbu_il2cpp_static::x86sym::render)
                    .unwrap_or_default()
            ),
            _ => {}
        }
    }
    Ok(())
}

/// 从 exe + 两份 metadata 静态推导 keys。
fn keys(args: Vec<String>) -> Result<(), String> {
    let o = parse_opts(args)?;
    let (exe, global, startup) = if let Some(game) = &o.game {
        layout_from_game(game)?
    } else {
        (
            o.exe.clone().ok_or("缺少 --game 或 --exe")?,
            o.global.clone().ok_or("缺少 --global")?,
            o.startup.clone().ok_or("缺少 --startup")?,
        )
    };
    println!("exe:      {}", exe.display());
    let out = sseilinbu_il2cpp_static::derive::derive(&exe, &global, &startup)?;
    for line in &out.log {
        println!("{line}");
    }
    if !out.failures.is_empty() {
        println!("未推导出的项:");
        for (k, v) in &out.failures {
            println!("  {k}: {v}");
        }
    }
    println!("已推导:   {} 项", out.found.len());
    let text = sseilinbu_il2cpp_static::derive::draft_json(&out);
    match &o.json {
        Some(p) => {
            if let Some(dir) = p.parent() {
                if !dir.as_os_str().is_empty() {
                    std::fs::create_dir_all(dir).map_err(|e| format!("创建 {} 失败: {e}", dir.display()))?;
                }
            }
            std::fs::write(p, &text).map_err(|e| format!("写 {} 失败: {e}", p.display()))?;
            println!("已写出:   {}", p.display());
        }
        None => println!("{text}"),
    }
    Ok(())
}

fn open_metadata(o: &Opts) -> Result<(Metadata, PathBuf), String> {
    let (exe, global, startup) = if let Some(game) = &o.game {
        layout_from_game(game)?
    } else {
        (
            o.exe.clone().ok_or("缺少 --game 或 --exe")?,
            o.global.clone().ok_or("缺少 --global")?,
            o.startup.clone().ok_or("缺少 --startup")?,
        )
    };
    let keys_path = o.keys.as_ref().ok_or("缺少 --keys")?.clone();
    let keys = Keys::load(&keys_path)?;
    let md = Metadata::open(&exe, &global, &startup, keys)?;
    Ok((md, exe))
}

/// 静态还原 proto schema 并打印摘要。
fn schema(args: Vec<String>) -> Result<(), String> {
    let o = parse_opts(args)?;
    let (md, exe) = open_metadata(&o)?;
    println!("exe:      {}", exe.display());
    let mut sc = sseilinbu_il2cpp_static::schema::Schema::new(&md)?;
    sc.build()?;
    match sc.base {
        Some(b) => println!("base:     [{}] {}", b, sc.types[b as usize].name),
        None => println!("base:     <none>"),
    }
    println!("cmd:      {:?}", sc.cmd_name);
    let mut roles: Vec<_> = sc.roles.iter().collect();
    roles.sort();
    println!("roles:    {:?}", roles);
    println!(
        "messages: {} (bytestrings {})",
        sc.message_set.len(),
        sc.bytestrings.len()
    );

    let limit = if o.count == 0 { usize::MAX } else { o.count };
    let mut tagged = 0usize;
    let mut total_fields = 0usize;
    let mut with_cmd = 0usize;
    let mut virtualized = 0usize;
    let mut out = String::new();
    let indexes: Vec<u32> = sc.message_set.iter().copied().take(limit).collect();
    for i in indexes {
        let m = sc.message(i)?;
        if m.cmd_id.is_some() {
            with_cmd += 1;
        }
        if m.virtualized {
            virtualized += 1;
        }
        if o.json.is_some() {
            out.push_str(&format!(
                "M\t{}\t{}\t{}\t{:#x}\t{:#x}\t{}\n",
                m.index,
                m.name,
                m.cmd_id.map(|c| c.to_string()).unwrap_or_default(),
                m.merge_from,
                m.write_to,
                if m.virtualized { 1 } else { 0 }
            ));
            for f in &m.fields {
                out.push_str(&format!(
                    "F\t{}\t{}\t{}\t{}\t{}\t{}\t{:?}\t{:?}\n",
                    m.name,
                    f.name,
                    f.number.map(|n| n.to_string()).unwrap_or_default(),
                    f.label,
                    f.ty,
                    f.wires.iter().map(|w| w.to_string()).collect::<Vec<_>>().join(","),
                    f.offset,
                    f.candidates
                ));
            }
        }
        if o.count != 0 {
            println!(
                "message {} idx={} cmd={:?} merge={:#x} write={:#x} fields={}{}",
                m.name,
                m.index,
                m.cmd_id,
                m.merge_from,
                m.write_to,
                m.fields.len(),
                if m.virtualized { " (virtualized)" } else { "" }
            );
            for f in &m.fields {
                total_fields += 1;
                if f.number.is_some() {
                    tagged += 1;
                }
                println!(
                    "  {:<26} {:>6} {:<9} {:<30} off={:?} wires={:?} cand={:?} {}",
                    f.name,
                    f.number.map(|n| n.to_string()).unwrap_or_else(|| "-".into()),
                    f.label,
                    f.ty,
                    f.offset,
                    f.wires,
                    f.candidates,
                    f.note
                );
            }
        } else {
            total_fields += m.fields.len();
            tagged += m.fields.iter().filter(|f| f.number.is_some()).count();
        }
    }
    println!("shown:    {tagged}/{total_fields} fields tagged, {with_cmd} with cmd, {virtualized} virtualized");
    let enums = sc.enums()?;
    println!("enums:    {}", enums.len());
    if let Some(path) = &o.json {
        std::fs::write(path, out).map_err(|e| format!("写 {} 失败: {e}", path.display()))?;
        println!("wrote {}", path.display());
    }
    Ok(())
}

/// 当前本地日期（UTC，够用于 dump 头注释）。
fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// 生成静态 proto（项目现有格式）。
fn proto(args: Vec<String>) -> Result<(), String> {
    let o = parse_opts(args)?;
    let out = o.json.as_ref().ok_or("缺少 --out")?.clone();
    let (md, exe) = open_metadata(&o)?;
    println!("exe:      {}", exe.display());
    let mut sc = sseilinbu_il2cpp_static::schema::Schema::new(&md)?;
    sc.build()?;
    let mut msgs = Vec::new();
    let mut tagged = 0usize;
    let mut total = 0usize;
    let indexes: Vec<u32> = sc.message_set.iter().copied().collect();
    for i in indexes {
        let m = sc.message(i)?;
        tagged += m.fields.iter().filter(|f| f.number.is_some()).count();
        total += m.fields.len();
        msgs.push(m);
    }
    let enums = sc.referenced_enums(&msgs)?;
    if let Some(path) = &o.merge {
        let text = std::fs::read_to_string(path).map_err(|e| format!("读 {} 失败: {e}", path.display()))?;
        let rt = sseilinbu_il2cpp_static::runtime_proto::RuntimeProto::parse(&text);
        let extra: std::collections::HashSet<String> = sc.enums()?.into_iter().map(|e| e.name).collect();
        let stats = sseilinbu_il2cpp_static::schema::merge_runtime(&mut msgs, &rt, &extra);
        println!(
            "merge: adopted {} numbers, retyped {} oneof cases, imported {} oneofs/{} cases",
            stats.adopted, stats.retyped, stats.oneofs, stats.cases
        );
        tagged = msgs
            .iter()
            .flat_map(|m| m.fields.iter())
            .filter(|f| f.number.is_some())
            .count();
    }
    sseilinbu_il2cpp_static::schema::infer_oneof_case_types(&mut msgs);
    println!(
        "messages: {} fields: {tagged}/{total} enums: {}",
        msgs.len(),
        enums.len()
    );
    let text = sseilinbu_il2cpp_static::schema::render(&msgs, &enums, &md.exe.version(), &today());
    std::fs::write(&out, text).map_err(|e| format!("写 {} 失败: {e}", out.display()))?;
    println!(
        "wrote {} ({} bytes)",
        out.display(),
        std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0)
    );
    Ok(())
}
