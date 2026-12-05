mod config;
mod discovery;
mod emit;
mod env;
mod journal;
mod model;
mod probe;
mod trace;

pub use model::{OneofInfo, ProtoField, ProtoMessage};

use sseilinbu_il2cpp_vm::diag;
use sseilinbu_il2cpp_vm::vm::Il2cppDomain;
use std::io::{self, Write};

pub fn dump<W: Write>(out: &mut W) -> io::Result<()> {
    let started = std::time::Instant::now();
    let limit = env::stage_limit();
    let message_limit = env::message_limit();
    let trace = env::trace();
    let no_gc = env::no_gc();
    let skip_serialize = env::skip_serialize();
    let skip_messages = env::skip_messages();
    let no_probe = env::no_probe();
    diag!(
        "[proto] stage 1: domain + attach_thread (module base 0x{:X}, stage limit {limit}, message limit {message_limit:?}, skip {skip_messages}, trace {trace}, nogc {no_gc}, skip serialize {skip_serialize}, no probe {no_probe})",
        sseilinbu_il2cpp_vm::ffi::base()
    );
    let domain = Il2cppDomain::get();
    domain.attach_thread();

    diag!("[proto] stage 2: discovering message classes");
    let mut messages = discovery::collect_messages();
    diag!("[proto] {} message classes", messages.len());
    if messages.is_empty() {
        diag!("[proto] no messages found; check MESSAGE_BASE_CLASS for this build");
    }
    if limit < 3 {
        diag!("[proto] stopping after stage 2 (stage limit {limit})");
        return Ok(());
    }

    let state = journal::load();
    // v1 日志只有 tag、没有 oneof 快照。若直接 apply，已解析消息会被跳过、oneof 重建不出来，
    // 而且 finished() 会把“空的 oneof”写回日志，等于把信息永久抹掉。所以 v1 一律当作
    // “没有日志”：忽略 attempted、重新全量探针，并把日志截断成 v2。
    let legacy_journal = state.oneofs.is_empty() && !state.tags.is_empty();
    if legacy_journal {
        diag!("[proto] journal is v1 layout (tags only, no oneof snapshots); ignoring it and rebuilding from scratch");
    }
    let (restored_messages, restored_fields) = if legacy_journal {
        (0usize, 0usize)
    } else {
        journal::apply(&state, &mut messages)
    };
    diag!(
        "[proto] journal: restored {restored_fields} tags in {restored_messages} messages, {} oneof snapshots ({:?})",
        state.oneofs.len(),
        state.path
    );
    if let Some(crashed) = &state.crashed {
        diag!("[proto] previous run crashed while probing {crashed}; skipping it this run");
    }
    let retry = env::retry();
    let empty_attempted = std::collections::HashSet::new();
    let attempted: &std::collections::HashSet<String> = if retry || legacy_journal {
        &empty_attempted
    } else {
        &state.attempted
    };
    if retry {
        diag!("[proto] retry mode: serialize pass will revisit messages with gaps");
    }
    let mut tag_journal = journal::open(env::reset_journal() || legacy_journal);
    if let Some(journal) = tag_journal.as_ref() {
        diag!("[proto] journal output: {}", journal.path().display());
    }

    // 静态阶段的未解析消息清单：设置后 stage 4/5 只探这些消息。
    let only_names: std::collections::HashSet<String> = env::only_messages()
        .and_then(|path| {
            let text = std::fs::read_to_string(&path).ok()?;
            diag!("[proto] only-probe list: {}", path.display());
            Some(text)
        })
        .map(|text| {
            text.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let only = (!only_names.is_empty()).then_some(&only_names);
    if let Some(only) = only {
        diag!("[proto] only-probe: {} messages", only.len());
    }

    diag!("[proto] stage 3: cmd id tracing");
    let resolved = trace::trace_cmd_ids(&mut messages);
    diag!("[proto] cmd id resolved for {resolved}/{} messages", messages.len());
    trace::slot_check(&messages);
    if limit < 4 {
        diag!("[proto] stopping after stage 3 (stage limit {limit})");
        return Ok(());
    }

    if no_probe {
        diag!("[proto] stage 4/5 skipped (SSEILINBU_PROTO_NOPROBE): schema only, no game code executed");
    } else {
        diag!("[proto] stage 4: serialize tag tracing");
        probe::selftest();
    }
    if !no_probe && no_gc {
        unsafe { sseilinbu_il2cpp_vm::ffi::il2cpp_gc_disable() };
        diag!("[proto] gc disabled for the rest of the dump (diagnostic)");
    }
    if no_probe || skip_serialize {
        if skip_serialize {
            diag!("[proto] serialize pass skipped (SSEILINBU_PROTO_NOSER)");
        }
    } else {
        let options = trace::ProbeOptions {
            limit: message_limit,
            skip: skip_messages,
            trace,
            crashed: state.crashed.as_deref(),
            attempted,
            only,
        };
        match trace::serialize_helper() {
            Some(helper) => trace::serialize_pass(&helper, &mut messages, &options, tag_journal.as_mut()),
            None => diag!(
                "[proto] serializer {}.{} not found; serialize pass skipped",
                config::serializer_class(),
                config::serialize_method()
            ),
        }
    }
    if limit < 5 {
        diag!("[proto] stopping after stage 4 (stage limit {limit})");
        return Ok(());
    }

    if !no_probe {
        diag!("[proto] stage 5: merge_from tag tracing");
        let options = trace::ProbeOptions {
            limit: message_limit,
            skip: skip_messages,
            trace,
            crashed: state.crashed.as_deref(),
            attempted,
            only,
        };
        trace::merge_from_pass(&mut messages, &options, tag_journal.as_mut());
    }
    if limit < 6 {
        diag!("[proto] stopping after stage 5 (stage limit {limit})");
        return Ok(());
    }

    diag!("[proto] stage 6: emitting proto");
    emit::write(out, &messages)?;
    out.flush()?;

    let tagged = messages
        .iter()
        .flat_map(|message| message.fields.iter())
        .filter(|field| field.traced)
        .count();
    let unresolved: usize = messages.iter().map(|message| message.unresolved()).sum();
    diag!(
        "[proto] done: {} messages, {tagged} tagged fields, {unresolved} unresolved, {:.1}s",
        messages.len(),
        started.elapsed().as_secs_f32()
    );

    Ok(())
}
