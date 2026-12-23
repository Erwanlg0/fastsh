use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use deno_task_shell::{ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader, ShellPipeWriter};
use futures::future::LocalBoxFuture;
use futures::FutureExt;
use grep_matcher::Matcher;
use grep_regex::RegexMatcherBuilder;
use ignore::WalkBuilder;

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::encoding::StreamDecoder;
use crate::output;
use crate::runner_win;
use crate::shell::fence::{
    resolve_safe_write_target, DirTargetPolicy, NullDevicePolicy, ResolvedWriteTarget,
};
use crate::shell::{
    arg_strings, dispatch_subcommand_raw, format_path_display, lookup_env_ci,
    raw_implies_dir_target, read_stdin, read_text_inputs, read_text_inputs_with_eol, read_text_records,
    MAX_STDIN,
    set_file_times, stdin_is_connected,
    utc_ymdhms_from_secs, write_pipes_async, ExecCtx, ExecStats, PathAccess, RegexClassMode,
    RegexClassState, SubcommandOutput,
};
use crate::workspace_cache;

const MAX_FMT_WIDTH: usize = 4096;
/// The widest field that `awk` fills in itself; the real `awk` does wider ones.
const MAX_AWK_WIDTH: usize = 1 << 20;

fn pipe_bytes(stdout: &mut ShellPipeWriter, stderr: &mut ShellPipeWriter, out: &[u8], err: &[u8]) {
    if !out.is_empty() {
        let _ = stdout.write_all(out);
    }
    if !err.is_empty() {
        let _ = stderr.write_all(err);
    }
}

/// Formats a `resolve_safe_write_target` refusal for `cmd`. The resolver's messages already
/// name the operand (`out/: Is a directory`) and carry no command prefix, so this only adds
/// `cmd: `; the bracketed `--root` fence message stays unprefixed like everywhere else.
fn write_target_err(cmd: &str, msg: &str) -> String {
    if msg.starts_with('[') {
        msg.to_string()
    } else {
        format!("{cmd}: {msg}")
    }
}

// ============================================================================
// Nested command dispatch shared by `xargs`, `env`, `time`, and `find -exec`
// ============================================================================

/// How many wrapper built-ins may nest on one thread (`env time env ... cmd`). Every level
/// re-enters the dispatcher synchronously on the caller's stack, so an argv made of thousands
/// of `env` words would otherwise overflow it.
pub(crate) const MAX_NESTED_DISPATCH_DEPTH: usize = 32;

/// Exit code reported when the nesting bound is hit (GNU `env`/`xargs` use 125 for
/// "the wrapper itself failed").
pub(crate) const NESTED_DISPATCH_DEPTH_EXIT: i32 = 125;

thread_local! {
    static NESTED_DISPATCH_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn nested_dispatch_depth() -> usize {
    NESTED_DISPATCH_DEPTH.with(std::cell::Cell::get)
}

/// Carries the caller's nesting depth onto a freshly spawned worker thread (`xargs -P`),
/// whose thread-local counter would otherwise restart at zero.
fn inherit_nested_dispatch_depth(depth: usize) {
    NESTED_DISPATCH_DEPTH.with(|d| d.set(depth));
}

struct NestedDispatchGuard;

impl NestedDispatchGuard {
    fn enter() -> Option<Self> {
        NESTED_DISPATCH_DEPTH.with(|d| {
            if d.get() >= MAX_NESTED_DISPATCH_DEPTH {
                None
            } else {
                d.set(d.get() + 1);
                Some(Self)
            }
        })
    }
}

impl Drop for NestedDispatchGuard {
    fn drop(&mut self) {
        NESTED_DISPATCH_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// Records on `ctx.stats` that a nested command's captured output was cut at the capture cap.
/// The wrapper replays the already-cut bytes, so the outer capture would never notice; the
/// run footer hint is the one place the loss is still reported. Same wording as the pipeline
/// stage notice in `shell/exec.rs`; one notice per run, so `xargs` over thousands of
/// truncating invocations cannot grow the footer without bound.
fn note_nested_truncation(ctx: &ExecCtx, name: &str, stdout_dropped: u64, stderr_dropped: u64) {
    if stdout_dropped == 0 && stderr_dropped == 0 {
        return;
    }
    const MARKER: &str = "MiB capture cap";
    let cap_mib = runner_win::MAX_PIPE_CAPTURE_BYTES / (1024 * 1024);
    let note = format!(
        "'{name}' output exceeded the {cap_mib} {MARKER} ({stdout_dropped} stdout / {stderr_dropped} stderr bytes dropped)"
    );
    let mut meta = ctx.stats.meta.lock();
    meta.hint = Some(match meta.hint.take() {
        Some(existing) if existing.contains(MARKER) => existing,
        Some(existing) if !existing.is_empty() => format!("{existing} · {note}"),
        _ => note,
    });
}

/// Runs `cmd_name args...` for a wrapper built-in through the binary-clean dispatcher and
/// returns its raw stdout/stderr bytes. Also applies the three rules every wrapper shares:
/// the nesting bound, `used_external` accounting, and capture-cap truncation reporting.
pub(crate) fn dispatch_nested_raw(
    wrapper: &str,
    cmd_name: &str,
    args: &[String],
    cwd: &Path,
    env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> SubcommandOutput {
    let Some(_guard) = NestedDispatchGuard::enter() else {
        return SubcommandOutput {
            exit_code: NESTED_DISPATCH_DEPTH_EXIT,
            stdout: Vec::new(),
            stderr: format!(
                "{wrapper}: nested command depth exceeds maximum ({MAX_NESTED_DISPATCH_DEPTH})\n"
            )
            .into_bytes(),
            truncated_stdout_bytes: 0,
            truncated_stderr_bytes: 0,
            external: false,
        };
    };
    let out = dispatch_subcommand_raw(cmd_name, args, cwd, env, ctx, stdin);
    if out.external {
        ctx.stats.used_external.store(true, Ordering::Relaxed);
    }
    note_nested_truncation(
        ctx,
        cmd_name,
        out.truncated_stdout_bytes,
        out.truncated_stderr_bytes,
    );
    out
}

// ============================================================================
// `cut`
// ============================================================================

pub struct CutCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for CutCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_cut_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

#[derive(Clone)]
struct RangeSpec {
    ranges: Vec<(usize, Option<usize>)>, // 1-based inclusive
}

impl RangeSpec {
    fn parse(spec: &str) -> Result<Self, String> {
        let mut ranges = Vec::new();
        for part in spec.split(',') {
            let p = part.trim();
            if p.is_empty() {
                return Err(format!("cut: invalid range '{spec}'"));
            }
            if let Some((a, b)) = p.split_once('-') {
                let a_tr = a.trim();
                let b_tr = b.trim();
                if a_tr.is_empty() && b_tr.is_empty() {
                    return Err(format!("cut: invalid range '{spec}'"));
                }
                let start = if a_tr.is_empty() {
                    1
                } else {
                    let v = a_tr
                        .parse::<usize>()
                        .map_err(|_| format!("cut: invalid range '{spec}'"))?;
                    if v == 0 {
                        return Err(format!("cut: fields and positions are numbered from 1: '{spec}'"));
                    }
                    v
                };
                let end = if b_tr.is_empty() {
                    None
                } else {
                    let v = b_tr
                        .parse::<usize>()
                        .map_err(|_| format!("cut: invalid range '{spec}'"))?;
                    if v == 0 {
                        return Err(format!("cut: fields and positions are numbered from 1: '{spec}'"));
                    }
                    if v < start {
                        return Err(format!("cut: invalid decreasing range '{spec}'"));
                    }
                    Some(v)
                };
                ranges.push((start, end));
            } else {
                let idx = p
                    .parse::<usize>()
                    .map_err(|_| format!("cut: invalid range '{spec}'"))?;
                if idx == 0 {
                    return Err(format!("cut: fields and positions are numbered from 1: '{spec}'"));
                }
                ranges.push((idx, Some(idx)));
            }
        }
        Ok(Self { ranges })
    }

    fn contains(&self, pos_1based: usize) -> bool {
        self.ranges
            .iter()
            .any(|&(s, e)| pos_1based >= s && e.map(|hi| pos_1based <= hi).unwrap_or(true))
    }
}

fn read_raw_inputs(
    files: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: &ShellPipeReader,
    cmd_name: &str,
    stderr: &mut ShellPipeWriter,
) -> Result<Vec<Arc<Vec<u8>>>, i32> {
    let targets = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files.to_vec()
    };
    let mut out = Vec::with_capacity(targets.len());
    for f in targets {
        let data: Arc<Vec<u8>> = if f == "-" {
            match read_stdin(stdin, ctx, 0) {
                Ok(buf) => Arc::new(buf),
                Err(e) => {
                    let _ = stderr.write_line(&format!("{cmd_name}: {f}: {e}"));
                    return Err(2);
                }
            }
        } else if crate::shell::fence::is_null_device(&f) {
            Arc::new(Vec::new())
        } else {
            let full = match ctx.resolve_path(cwd, &f, PathAccess::Read) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    return Err(1);
                }
            };
            match workspace_cache::global().read_file_verified(&full) {
                Ok(b) => b,
                Err(e) => {
                    let _ = stderr.write_line(&format!("{cmd_name}: {f}: {e}"));
                    return Err(2);
                }
            }
        };
        out.push(data);
    }
    Ok(out)
}

pub(crate) const CUT_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("only_delimited", Some('s'), Some("only-delimited")),
    FlagSpec::flag("complement", None, Some("complement")),
    FlagSpec::str("delimiter", Some('d'), Some("delimiter")),
    FlagSpec::str("fields", Some('f'), Some("fields")),
    FlagSpec::str("chars", Some('c'), Some("characters")),
    FlagSpec::str("bytes", Some('b'), Some("bytes")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_cut_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("cut", CUT_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 1;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "cut",
            "[OPTIONS] [FILE...]",
            "Print selected parts of lines from each FILE or stdin.",
            CUT_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }
    let delim = parsed
        .last_str("delimiter")
        .and_then(|v| v.chars().next())
        .unwrap_or('\t');
    let only_delimited = parsed.has("only_delimited");
    let complement = parsed.has("complement");
    let mode = parsed.last_of(&["fields", "chars", "bytes"]);
    let fields = match parsed.last_str("fields") {
        Some(v) => match RangeSpec::parse(v) {
            Ok(r) => Some(r),
            Err(e) => {
                let _ = stderr.write_line(&e);
                return 1;
            }
        },
        None => None,
    };
    let chars_spec = match parsed.last_str("chars") {
        Some(v) => match RangeSpec::parse(v) {
            Ok(r) => Some(r),
            Err(e) => {
                let _ = stderr.write_line(&e);
                return 1;
            }
        },
        None => None,
    };
    let bytes_spec = match parsed.last_str("bytes") {
        Some(v) => match RangeSpec::parse(v) {
            Ok(r) => Some(r),
            Err(e) => {
                let _ = stderr.write_line(&e);
                return 1;
            }
        },
        None => None,
    };
    let files = parsed.into_positionals();

    let Some(active_mode) = mode else {
        let _ = stderr.write_line("cut: specify -f <fields>, -c <chars>, or -b <bytes>");
        return 1;
    };

    let mut out_bytes = Vec::new();
    if active_mode == "bytes" {
        if let Some(ref spec) = bytes_spec {
            let raw_chunks = match read_raw_inputs(&files, cwd, ctx, &stdin, "cut", stderr) {
                Ok(c) => c,
                Err(c) => return c,
            };
            for buf in raw_chunks {
                if buf.is_empty() {
                    continue;
                }
                let mut start = 0usize;
                while start < buf.len() {
                    let end = memchr::memchr(b'\n', &buf[start..])
                        .map(|off| start + off)
                        .unwrap_or(buf.len());
                    let line = &buf[start..end];
                    for (idx, &b) in line.iter().enumerate() {
                        if spec.contains(idx + 1) ^ complement {
                            out_bytes.push(b);
                        }
                    }
                    out_bytes.push(b'\n');
                    if end == buf.len() {
                        break;
                    }
                    start = end + 1;
                }
            }
        }
        pipe_bytes(stdout, stderr, &out_bytes, b"");
        return 0;
    }

    let lines = match read_text_inputs_with_eol(&files, cwd, ctx, &stdin, "cut", stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };

    for (clean, eol) in lines {
        let out_eol = if eol.is_empty() { "\n" } else { eol };
        match active_mode {
            "chars" => {
                if let Some(ref spec) = chars_spec {
                    let mut tmp = [0u8; 4];
                    for (idx, ch) in clean.chars().enumerate() {
                        if spec.contains(idx + 1) ^ complement {
                            out_bytes.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                        }
                    }
                    out_bytes.extend_from_slice(out_eol.as_bytes());
                }
            }
            _ => {
                if let Some(ref spec) = fields {
                    if !clean.contains(delim) {
                        if !only_delimited {
                            out_bytes.extend_from_slice(clean.as_bytes());
                            out_bytes.extend_from_slice(out_eol.as_bytes());
                        }
                        continue;
                    }
                    let mut picked = Vec::new();
                    for (idx, part) in clean.split(delim).enumerate() {
                        if spec.contains(idx + 1) ^ complement {
                            picked.push(part);
                        }
                    }
                    out_bytes.extend_from_slice(picked.join(&delim.to_string()).as_bytes());
                    out_bytes.extend_from_slice(out_eol.as_bytes());
                }
            }
        }
    }
    pipe_bytes(stdout, stderr, &out_bytes, b"");
    0
}

// ============================================================================
// `tr`
// ============================================================================

pub struct TrCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for TrCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || run_tr_sync(&args, &ctx, stdin, &mut stdout, &mut stderr))
                .await
                .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn parse_tr_atom(bytes: &[u8], i: &mut usize) -> u8 {
    if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
        *i += 1;
        match bytes[*i] {
            b'a' => {
                *i += 1;
                0x07
            }
            b'b' => {
                *i += 1;
                0x08
            }
            b'f' => {
                *i += 1;
                0x0c
            }
            b'n' => {
                *i += 1;
                b'\n'
            }
            b'r' => {
                *i += 1;
                b'\r'
            }
            b't' => {
                *i += 1;
                b'\t'
            }
            b'v' => {
                *i += 1;
                0x0b
            }
            b'\\' => {
                *i += 1;
                b'\\'
            }
            d @ b'0'..=b'7' => {
                let max_extra = if d <= b'3' { 2 } else { 1 };
                let mut val = (d - b'0') as u16;
                *i += 1;
                for _ in 0..max_extra {
                    if *i < bytes.len() && matches!(bytes[*i], b'0'..=b'7') {
                        val = val * 8 + (bytes[*i] - b'0') as u16;
                        *i += 1;
                    } else {
                        break;
                    }
                }
                val as u8
            }
            other => {
                *i += 1;
                other
            }
        }
    } else {
        let b = bytes[*i];
        *i += 1;
        b
    }
}

fn expand_tr_set(spec: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let bytes = spec.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        let class_hit: Option<(usize, &[u8])> = if rest.starts_with(b"[:lower:]") {
            out.extend(b'a'..=b'z');
            Some((9, &[]))
        } else if rest.starts_with(b"[:upper:]") {
            out.extend(b'A'..=b'Z');
            Some((9, &[]))
        } else if rest.starts_with(b"[:digit:]") {
            out.extend(b'0'..=b'9');
            Some((9, &[]))
        } else if rest.starts_with(b"[:alpha:]") {
            out.extend(b'A'..=b'Z');
            out.extend(b'a'..=b'z');
            Some((9, &[]))
        } else if rest.starts_with(b"[:alnum:]") {
            out.extend((0u8..=127).filter(|b| b.is_ascii_alphanumeric()));
            Some((9, &[]))
        } else if rest.starts_with(b"[:xdigit:]") {
            out.extend((0u8..=127).filter(|b| b.is_ascii_hexdigit()));
            Some((10, &[]))
        } else if rest.starts_with(b"[:blank:]") {
            out.extend(*b"\t ");
            Some((9, &[]))
        } else if rest.starts_with(b"[:space:]") {
            out.extend(*b"\t\n\x0b\x0c\r ");
            Some((9, &[]))
        } else if rest.starts_with(b"[:cntrl:]") {
            out.extend(0u8..=31);
            out.push(127);
            Some((9, &[]))
        } else if rest.starts_with(b"[:punct:]") {
            out.extend((0u8..=127).filter(|b| b.is_ascii_punctuation()));
            Some((9, &[]))
        } else if rest.starts_with(b"[:print:]") {
            out.extend(0x20u8..=0x7e);
            Some((9, &[]))
        } else if rest.starts_with(b"[:graph:]") {
            out.extend(0x21u8..=0x7e);
            Some((9, &[]))
        } else {
            None
        };
        if let Some((advance, _)) = class_hit {
            i += advance;
            continue;
        }

        let actual = parse_tr_atom(bytes, &mut i);
        if i < bytes.len() && bytes[i] == b'-' && i + 1 < bytes.len() && !bytes[i + 1..].starts_with(b"[:") {
            i += 1;
            let end_b = parse_tr_atom(bytes, &mut i);
            if actual > end_b {
                return Err(format!(
                    "tr: range-endpoints of '{}-{}' are in reverse collating sequence order",
                    actual as char, end_b as char
                ));
            }
            out.extend(actual..=end_b);
            continue;
        }
        out.push(actual);
    }
    Ok(out)
}

pub(crate) const TR_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("delete", Some('d'), Some("delete")),
    FlagSpec::flag("squeeze", Some('s'), Some("squeeze-repeats")),
    FlagSpec::flag("complement", Some('c'), Some("complement")),
    FlagSpec::flag("complement", Some('C'), None),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_tr_sync(
    args: &[String],
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("tr", TR_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 1;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "tr",
            "[OPTIONS] SET1 [SET2]",
            "Translate, squeeze, or delete bytes from standard input.",
            TR_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }
    let delete = parsed.has("delete");
    let squeeze = parsed.has("squeeze");
    let complement = parsed.has("complement");
    let sets = parsed.into_positionals();
    if sets.is_empty() {
        let _ = stderr.write_line("tr: missing set1");
        return 1;
    }

    let set1_raw = match expand_tr_set(&sets[0]) {
        Ok(v) => v,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 1;
        }
    };
    let set2 = match sets.get(1) {
        Some(s) => match expand_tr_set(s) {
            Ok(v) => v,
            Err(e) => {
                let _ = stderr.write_line(&e);
                return 1;
            }
        },
        None => Vec::new(),
    };

    let raw = match read_stdin(&stdin, ctx, 0) {
        Ok(raw) => raw,
        Err(e) => {
            let _ = stderr.write_line(&format!("tr: {e}"));
            return 1;
        }
    };

    let mut set1_mask = [false; 256];
    for &b in &set1_raw {
        set1_mask[b as usize] = true;
    }
    let effective_set1: Vec<u8> = if complement {
        (0u8..=255).filter(|&b| !set1_mask[b as usize]).collect()
    } else {
        set1_raw
    };

    let mut delete_mask = [false; 256];
    if delete {
        for &b in &effective_set1 {
            delete_mask[b as usize] = true;
        }
    }

    let mut trans_map: [u8; 256] = std::array::from_fn(|i| i as u8);
    if !delete && !set2.is_empty() {
        let last_s2 = set2[set2.len() - 1];
        for (idx, &b) in effective_set1.iter().enumerate() {
            trans_map[b as usize] = set2.get(idx).copied().unwrap_or(last_s2);
        }
    }

    let mut squeeze_mask = [false; 256];
    if squeeze {
        if !set2.is_empty() {
            for &b in &set2 {
                squeeze_mask[b as usize] = true;
            }
        } else if !delete {
            for &b in &effective_set1 {
                squeeze_mask[b as usize] = true;
            }
        }
    }

    let mut out = Vec::with_capacity(raw.len());
    let mut last_out: Option<u8> = None;
    for &b in &raw {
        if delete && delete_mask[b as usize] {
            continue;
        }
        let mapped = trans_map[b as usize];
        if squeeze && squeeze_mask[mapped as usize] && last_out == Some(mapped) {
            continue;
        }
        out.push(mapped);
        last_out = Some(mapped);
    }

    pipe_bytes(stdout, stderr, &out, b"");
    0
}

// ============================================================================
// `tee` (`--root` guarded)
// ============================================================================

pub struct TeeCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for TeeCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_tee_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

const TEE_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("append", Some('a'), Some("append")),
    FlagSpec::flag("ignore_interrupts", Some('i'), Some("ignore-interrupts")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_tee_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("tee", TEE_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 1;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "tee",
            "[OPTIONS] [FILE...]",
            "Copy standard input to each FILE, and also to standard output.",
            TEE_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }
    let append = parsed.has("append");
    let files = parsed.into_positionals();
    let data = match read_stdin(&stdin, ctx, 0) {
        Ok(data) => data,
        Err(e) => {
            let _ = stderr.write_line(&format!("tee: {e}"));
            return 1;
        }
    };
    let _ = stdout.write_all(&data);
    let mut code = 0;
    for f in files {
        if raw_implies_dir_target(&f) {
            let _ = stderr.write_line(&format!("tee: {f}: Is a directory"));
            code = 1;
            continue;
        }
        let target = match resolve_safe_write_target(
            &f,
            cwd,
            ctx.root.as_deref(),
            DirTargetPolicy::Error,
            NullDevicePolicy::AllowSink,
        ) {
            Ok(t) => t,
            Err(msg) => {
                let _ = stderr.write_line(&write_target_err("tee", &msg));
                code = 1;
                continue;
            }
        };
        let clean = match target {
            ResolvedWriteTarget::NullSink => continue,
            ResolvedWriteTarget::Stdout => {
                let _ = stdout.write_all(&data);
                continue;
            }
            ResolvedWriteTarget::Stderr => {
                let _ = stderr.write_all(&data);
                continue;
            }
            ResolvedWriteTarget::File(path) => path,
        };
        let res = if append {
            OpenOptions::new().create(true).append(true).open(&clean)
        } else {
            File::create(&clean)
        };
        match res.and_then(|mut file| file.write_all(&data)) {
            Ok(()) => workspace_cache::global().invalidate_file_mutation(&clean, true),
            Err(e) => {
                let _ = stderr.write_line(&format!("tee: {f}: {e}"));
                code = 1;
            }
        }
    }
    code
}

// ============================================================================
// `xargs` (parallel + in-process built-in fast path)
// ============================================================================

pub struct XargsCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for XargsCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_xargs_sync(&args, &cwd, &env, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn split_xargs_items(
    bytes: &[u8],
    null_sep: bool,
    line_mode: bool,
    ctx: &ExecCtx,
) -> Vec<String> {
    let pref = ctx.fallback_preference();
    if null_sep {
        return bytes
            .split(|&b| b == 0)
            .filter(|seg| !seg.is_empty())
            .map(|seg| {
                let dec = crate::encoding::decode_bytes_smart(seg, pref, true);
                ctx.record_lossy_replacements(dec.invalid_sequences);
                dec.text
            })
            .collect();
    }
    let dec = crate::encoding::decode_bytes_smart(bytes, pref, true);
    ctx.record_lossy_replacements(dec.invalid_sequences);
    let raw = dec.text;
    if line_mode {
        return raw
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.to_string())
            .collect();
    }
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if ch == '\\' && q == '"' {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            } else {
                cur.push(ch);
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                items.push(std::mem::take(&mut cur));
            }
        } else if ch == '\\' {
            if let Some(n) = chars.next() {
                cur.push(n);
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        items.push(cur);
    }
    items
}

/// The exit code of `xargs` after a command that ended with `code`.
fn xargs_status(code: i32) -> i32 {
    match code {
        0 | 126 | 127 => code,
        255 => 124,
        _ => 123,
    }
}

fn chunk_xargs_args(base_args: &[String], items: &[String], max_args: Option<usize>) -> Vec<Vec<String>> {
    const CMDLINE_BUDGET_BYTES: usize = 16_384;
    let base_bytes: usize = base_args.iter().map(|s| s.len() + 3).sum();
    let max_n = max_args.unwrap_or(4096);
    let mut out = Vec::new();
    let mut cur = base_args.to_vec();
    let mut cur_bytes = base_bytes;
    let mut cur_count = 0usize;

    for item in items {
        let item_bytes = item.len() + 3;
        if cur_count > 0 && (cur_count >= max_n || cur_bytes + item_bytes > CMDLINE_BUDGET_BYTES) {
            out.push(std::mem::replace(&mut cur, base_args.to_vec()));
            cur_bytes = base_bytes;
            cur_count = 0;
        }
        cur.push(item.clone());
        cur_bytes += item_bytes;
        cur_count += 1;
    }
    if cur_count > 0 {
        out.push(cur);
    }
    out
}

pub(crate) const XARGS_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("null", Some('0'), Some("null")),
    FlagSpec::flag("no_run_empty", Some('r'), Some("no-run-if-empty")),
    FlagSpec::flag("trace", Some('t'), Some("verbose")),
    FlagSpec::usize_range("max_args", Some('n'), Some("max-args"), 1, usize::MAX),
    FlagSpec::usize_range("max_procs", Some('P'), Some("max-procs"), 0, usize::MAX),
    FlagSpec::str("replace", Some('I'), Some("replace")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_xargs_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse(
        "xargs",
        XARGS_SPECS,
        args,
        ParseOptions {
            stop_at_first_positional: true,
            ..Default::default()
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 1;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "xargs",
            "[OPTIONS] [COMMAND [INITIAL-ARGS...]]",
            "Build and execute command lines from standard input.",
            XARGS_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }
    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
        return 124;
    }
    let null_sep = parsed.has("null");
    let no_run_empty = parsed.has("no_run_empty");
    let trace = parsed.has("trace");
    let max_args = parsed.last_usize("max_args");
    let replace_str = parsed.last_str("replace").map(str::to_string);
    if replace_str.as_deref() == Some("") {
        let _ = stderr.write_line("xargs: replace-str must not be empty");
        return 1;
    }
    let max_procs: usize = match parsed.last_usize("max_procs") {
        Some(0) => std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 16),
        Some(n) => n.clamp(1, 16),
        None => 1,
    };
    let pos = parsed.into_positionals();

    let data = match read_stdin(&stdin, ctx, 0) {
        Ok(data) => data,
        Err(e) => {
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return 124;
            }
            let _ = stderr.write_line(&format!("xargs: {e}"));
            return 1;
        }
    };
    // A list that the time limit cut off must not start anything.
    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
        return 124;
    }
    let mut items = split_xargs_items(&data, null_sep, replace_str.is_some(), ctx);
    // An argument cannot hold a NUL, so it ends there, as with the real `xargs`.
    for item in &mut items {
        item.truncate(item.find('\0').unwrap_or(item.len()));
    }
    let (cmd_name, base_args): (String, Vec<String>) = if let Some(first) = pos.first() {
        (first.clone(), pos[1..].to_vec())
    } else if let Some(ref repl) = replace_str {
        ("echo".to_string(), vec![repl.clone()])
    } else {
        ("echo".to_string(), Vec::new())
    };

    let format_trace = |c: &str, inv_args: &[String]| -> String {
        let mut line = String::from(c);
        for a in inv_args {
            line.push(' ');
            line.push_str(a);
        }
        line.push('\n');
        line
    };

    if items.is_empty() {
        if no_run_empty || replace_str.is_some() {
            return 0;
        }
        if trace {
            let _ = stderr.write_all(format_trace(&cmd_name, &base_args).as_bytes());
        }
        let out = dispatch_nested_raw("xargs", &cmd_name, &base_args, cwd, env, ctx, None);
        pipe_bytes(stdout, stderr, &out.stdout, &out.stderr);
        return if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            124
        } else {
            xargs_status(out.exit_code)
        };
    }

    let invocations: Vec<(String, Vec<String>)> = if let Some(ref repl) = replace_str {
        items
            .into_iter()
            .map(|item| {
                let c = cmd_name.replace(repl, &item);
                let a = base_args
                    .iter()
                    .map(|arg| arg.replace(repl, &item))
                    .collect::<Vec<_>>();
                (c, a)
            })
            .collect()
    } else {
        chunk_xargs_args(&base_args, &items, max_args)
            .into_iter()
            .map(|a| (cmd_name.clone(), a))
            .collect()
    };

    let mut overall_code = 0;
    if max_procs <= 1 || invocations.len() <= 1 {
        for (inv_cmd, inv_args) in invocations {
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return 124;
            }
            if trace {
                let _ = stderr.write_all(format_trace(&inv_cmd, &inv_args).as_bytes());
            }
            let out = dispatch_nested_raw("xargs", &inv_cmd, &inv_args, cwd, env, ctx, None);
            pipe_bytes(stdout, stderr, &out.stdout, &out.stderr);
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return 124;
            }
            if out.exit_code != 0 {
                overall_code = xargs_status(out.exit_code);
            }
            if matches!(overall_code, 124 | 126 | 127) {
                break;
            }
        }
    } else {
        // Parallel workers never touch the real pipes: each invocation's raw stdout/stderr
        // bytes are buffered whole and replayed in input order after the join, so output
        // from different workers can never interleave (not even mid-byte-sequence).
        let workers = max_procs.min(invocations.len());
        let queue =
            parking_lot::Mutex::new(invocations.into_iter().enumerate().collect::<VecDeque<_>>());
        let results = parking_lot::Mutex::new(Vec::<(usize, SubcommandOutput)>::new());
        let parent_depth = nested_dispatch_depth();
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    inherit_nested_dispatch_depth(parent_depth);
                    loop {
                        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        let next = queue.lock().pop_front();
                        let Some((idx, (inv_cmd, inv_args))) = next else {
                            break;
                        };
                        let mut out =
                            dispatch_nested_raw("xargs", &inv_cmd, &inv_args, cwd, env, ctx, None);
                        if trace {
                            let mut traced = format_trace(&inv_cmd, &inv_args).into_bytes();
                            traced.extend_from_slice(&out.stderr);
                            out.stderr = traced;
                        }
                        results.lock().push((idx, out));
                    }
                });
            }
        });
        let mut done = results.into_inner();
        done.sort_by_key(|r| r.0);
        for (_, out) in done {
            pipe_bytes(stdout, stderr, &out.stdout, &out.stderr);
            if out.exit_code != 0 {
                overall_code = xargs_status(out.exit_code);
            }
        }
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return 124;
        }
    }
    overall_code
}

// ============================================================================
// `nl`, `stat`, `du`, `basename`, `dirname`, `realpath`, `touch`, `printf`, `which`, `env`, `fold`
// ============================================================================

pub struct SeqCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for SeqCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        async move {
            let args = arg_strings(&context.args);
            let (mut stdout, mut stderr) = (context.stdout, context.stderr);
            let code = tokio::task::spawn_blocking(move || {
                let (code, out, err) = run_seq_sync(&args);
                let _ = stdout.write_all(out.as_bytes());
                let _ = stderr.write_all(err.as_bytes());
                code
            });
            ExecuteResult::from_exit_code(code.await.unwrap_or(1))
        }
        .boxed_local()
    }
}

/// A parsed `seq` call. The numbers are integers scaled by `10^scale`, so steps are exact.
pub(crate) struct SeqPlan {
    first: i128,
    step: i128,
    count: u64,
    scale: u32,
    decimals: usize,
    separator: String,
    equal_width: bool,
}

/// More numbers than any script reads; the limit keeps a typo from filling the memory.
const MAX_SEQ_COUNT: u64 = 10_000_000;

pub(crate) fn parse_seq_args(args: &[String]) -> Result<SeqPlan, String> {
    let mut separator = "\n".to_string();
    let mut equal_width = false;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let is_number =
            arg[1.min(arg.len())..].starts_with(|c: char| c.is_ascii_digit() || c == '.');
        if !arg.starts_with('-') || is_number {
            break;
        }
        i += 1;
        if arg == "--" {
            break;
        }
        if let Some(value) = arg.strip_prefix("--separator=") {
            separator = value.to_string();
        } else if arg == "-s" || arg == "--separator" {
            let value = args
                .get(i)
                .ok_or("seq: option requires an argument -- 's'")?;
            separator = value.clone();
            i += 1;
        } else if arg == "-w" || arg == "--equal-width" {
            equal_width = true;
        } else if let Some(value) = arg.strip_prefix("-s") {
            separator = value.to_string();
        } else {
            return Err(format!("seq: unsupported flag '{arg}'"));
        }
    }
    let operands = &args[i..];
    let (first, step, last) = match operands {
        [last] => ("1", "1", last.as_str()),
        [first, last] => (first.as_str(), "1", last.as_str()),
        [first, step, last] => (first.as_str(), step.as_str(), last.as_str()),
        [] => return Err("seq: missing operand".to_string()),
        [_, _, _, extra, ..] => return Err(format!("seq: extra operand '{extra}'")),
    };
    let decimals_of = |s: &str| s.split_once('.').map_or(0, |(_, frac)| frac.len());
    let scale = [first, step, last]
        .into_iter()
        .map(decimals_of)
        .max()
        .unwrap_or(0);
    let parse = |s: &str| -> Result<i128, String> {
        let invalid = || format!("seq: invalid floating point argument: '{s}'");
        let unsigned = s.strip_prefix(['-', '+']).unwrap_or(s);
        let (whole, frac) = unsigned.split_once('.').unwrap_or((unsigned, ""));
        let digits = format!("{whole}{frac:0<scale$}");
        if whole.len() + frac.len() == 0
            || digits.len() > 30
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(invalid());
        }
        let value: i128 = digits.parse().map_err(|_| invalid())?;
        Ok(if s.starts_with('-') { -value } else { value })
    };
    let decimals = decimals_of(first).max(decimals_of(step));
    let (first, step, last) = (parse(first)?, parse(step)?, parse(last)?);
    if step == 0 {
        return Err("seq: invalid Zero increment value: '0'".to_string());
    }
    let span = if step > 0 { last - first } else { first - last };
    let count = if span < 0 { 0 } else { span / step.abs() + 1 };
    if count > MAX_SEQ_COUNT as i128 {
        return Err(format!(
            "seq: more than {MAX_SEQ_COUNT} numbers are not supported by fastsh"
        ));
    }
    Ok(SeqPlan {
        first,
        step,
        count: count as u64,
        scale: scale as u32,
        decimals,
        separator,
        equal_width,
    })
}

pub(crate) fn run_seq_sync(args: &[String]) -> (i32, String, String) {
    let plan = match parse_seq_args(args) {
        Ok(plan) => plan,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    let unit = 10i128.pow(plan.scale);
    let show = |v: i128| {
        let sign = if v < 0 { "-" } else { "" };
        let (whole, frac) = (v.abs() / unit, v.abs() % unit);
        if plan.decimals == 0 {
            return format!("{sign}{whole}");
        }
        let frac = format!("{frac:0width$}", width = plan.scale as usize);
        format!("{sign}{whole}.{}", &frac[..plan.decimals])
    };
    if plan.count == 0 {
        return (0, String::new(), String::new());
    }
    let end = plan.first + plan.step * (plan.count as i128 - 1);
    let width = show(plan.first).len().max(show(end).len());
    let mut out = String::new();
    for n in 0..plan.count {
        if n > 0 {
            out.push_str(&plan.separator);
        }
        let text = show(plan.first + plan.step * n as i128);
        match text.strip_prefix('-') {
            _ if !plan.equal_width => out.push_str(&text),
            Some(digits) => out.push_str(&format!("-{digits:0>w$}", w = width - 1)),
            None => out.push_str(&format!("{text:0>width$}")),
        }
    }
    out.push('\n');
    (0, out, String::new())
}

pub struct NlCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for NlCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_nl_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(crate) const NL_SPECS: &[FlagSpec] = &[
    FlagSpec::str("body_numbering", Some('b'), Some("body-numbering")),
    FlagSpec::usize_range("width", Some('w'), Some("number-width"), 1, usize::MAX),
    FlagSpec::str("sep", Some('s'), Some("number-separator")),
    FlagSpec::usize_range("start", Some('v'), Some("starting-line-number"), 0, usize::MAX),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_nl_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("nl", NL_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 1;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "nl",
            "[OPTIONS] [FILE...]",
            "Number lines of files or standard input.",
            NL_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }
    let style = parsed.last_str("body_numbering").unwrap_or("t").to_string();
    if !matches!(style.as_str(), "a" | "t" | "n") {
        let _ = stderr.write_line(&format!("nl: invalid body numbering style: '{style}'"));
        return 1;
    }
    let width = parsed.last_usize("width").unwrap_or(6).min(MAX_FMT_WIDTH);
    let sep = parsed.last_str("sep").unwrap_or("\t").to_string();
    let start_num = parsed.last_usize("start").unwrap_or(1);
    let files = parsed.into_positionals();
    let lines = match read_text_inputs_with_eol(&files, cwd, ctx, &stdin, "nl", stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };
    let width = width.clamp(1, MAX_FMT_WIDTH);
    let mut out = String::new();
    let mut num = start_num;
    for (clean, eol) in lines {
        let out_eol = if eol.is_empty() { "\n" } else { eol };
        if style == "n" || (style == "t" && clean.is_empty()) {
            let blank = width + sep.len();
            out.push_str(&format!("{:>blank$}{clean}{out_eol}", ""));
        } else {
            out.push_str(&format!("{num:>width$}{sep}{clean}{out_eol}"));
            num += 1;
        }
    }
    pipe_bytes(stdout, stderr, out.as_bytes(), b"");
    0
}

pub struct StatCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for StatCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                let (c, out, err) = run_stat_sync(&args, &cwd, &ctx);
                pipe_bytes(&mut stdout, &mut stderr, out.as_bytes(), err.as_bytes());
                c
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(crate) const STAT_SPECS: &[FlagSpec] = &[
    FlagSpec::str("printf", None, Some("printf")),
    FlagSpec::flag("lines", Some('l'), Some("lines")),
    FlagSpec::str("format", Some('c'), Some("format")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn stat_unsupported_format(parsed: &crate::args::ParsedArgs) -> Option<String> {
    let printf = parsed.last_str("printf");
    let fmt = printf.or_else(|| parsed.last_str("format"))?;
    let mut chars = fmt.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' && printf.is_some() {
            chars.next();
        } else if ch == '%' {
            match chars.next() {
                Some(c) if "%snNFxXyYzZwWbBaAuUgGhiodDtT".contains(c) => {}
                Some(c) => return Some(format!("stat: unsupported format directive %{c}")),
                None => return Some("stat: incomplete format directive %".into()),
            }
        }
    }
    None
}

#[derive(Default)]
pub(crate) struct StatDetails {
    pub(crate) inode: u64,
    pub(crate) device: u32,
    pub(crate) links: u32,
    blocks: u64,
    change_ns: i128,
}

#[cfg(windows)]
pub(crate) fn stat_details(path: &Path) -> std::io::Result<StatDetails> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, FileStandardInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
        BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_READ_ATTRIBUTES, FILE_STANDARD_INFO,
    };
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let handle = file.as_raw_handle();
    let mut id = BY_HANDLE_FILE_INFORMATION::default();
    let mut basic = FILE_BASIC_INFO::default();
    let mut standard = FILE_STANDARD_INFO::default();
    // SAFETY: file owns the live handle and each output buffer matches its information class.
    let ok = unsafe {
        GetFileInformationByHandle(handle, &mut id) != 0
            && GetFileInformationByHandleEx(
                handle,
                FileBasicInfo,
                (&mut basic as *mut FILE_BASIC_INFO).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            ) != 0
            && GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                (&mut standard as *mut FILE_STANDARD_INFO).cast(),
                std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
            ) != 0
    };
    if !ok {
        return Err(std::io::Error::last_os_error());
    }
    Ok(StatDetails {
        inode: (u64::from(id.nFileIndexHigh) << 32) | u64::from(id.nFileIndexLow),
        device: id.dwVolumeSerialNumber,
        links: id.nNumberOfLinks,
        // Git for Windows stat reports allocated space in 1 KiB units, including resident data.
        blocks: (standard.AllocationSize.max(0) as u64).div_ceil(1024),
        change_ns: (i128::from(basic.ChangeTime) - 116_444_736_000_000_000) * 100,
    })
}

#[cfg(not(windows))]
pub(crate) fn stat_details(path: &Path) -> std::io::Result<StatDetails> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path)?;
    Ok(StatDetails {
        inode: m.ino(),
        device: m.dev() as u32,
        links: m.nlink() as u32,
        blocks: m.blocks().div_ceil(2),
        change_ns: i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec()),
    })
}

// Git Bash's default noacl mounts report the current token, including for
// files owned by another Windows account. Local SIDs use the MSYS 0x30000 base.
#[cfg(windows)]
fn stat_account() -> Option<(u32, u32, String)> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LookupAccountSidW,
        TokenPrimaryGroup, TokenUser, TOKEN_PRIMARY_GROUP, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = std::ptr::null_mut();
    // SAFETY: the token is owned for both queries. The aligned buffer holds
    // the returned structure and SID together until we finish reading them.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let _token = OwnedHandle::from_raw_handle(token);
        let mut ids = [0; 2];
        let mut user = String::from("UNKNOWN");
        for (index, class) in [TokenUser, TokenPrimaryGroup].into_iter().enumerate() {
            let mut buf = [0usize; 64];
            let mut len = 0;
            if GetTokenInformation(
                token,
                class,
                buf.as_mut_ptr().cast(),
                std::mem::size_of_val(&buf) as u32,
                &mut len,
            ) == 0
            {
                return None;
            }
            let sid = if class == TokenUser {
                (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid
            } else {
                (*buf.as_ptr().cast::<TOKEN_PRIMARY_GROUP>()).PrimaryGroup
            };
            let last = (*GetSidSubAuthorityCount(sid)).checked_sub(1)?;
            ids[index] = (*GetSidSubAuthority(sid, u32::from(last))).checked_add(0x30000)?;
            if class == TokenUser {
                let mut name = [0u16; 256];
                let mut domain = [0u16; 256];
                let mut name_len = name.len() as u32;
                let mut domain_len = domain.len() as u32;
                let mut kind = 0;
                if LookupAccountSidW(
                    std::ptr::null(),
                    sid,
                    name.as_mut_ptr(),
                    &mut name_len,
                    domain.as_mut_ptr(),
                    &mut domain_len,
                    &mut kind,
                ) != 0
                {
                    user = String::from_utf16_lossy(&name[..name_len as usize]);
                }
            }
        }
        Some((ids[0], ids[1], user))
    }
}

#[cfg(not(windows))]
fn stat_account() -> Option<(u32, u32, String)> {
    None
}

fn stat_timestamp(ns: i128, human: bool) -> String {
    let secs = ns.div_euclid(1_000_000_000) as i64;
    if !human {
        return secs.to_string();
    }
    let frac = ns.rem_euclid(1_000_000_000);
    let (y, m, d, h, min, s, offset, _) = local_ymdhms_from_secs(secs);
    let sign = if offset < 0 { '-' } else { '+' };
    let minutes = offset.unsigned_abs() / 60;
    format!(
        "{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02}.{frac:09} {sign}{:02}{:02}",
        minutes / 60,
        minutes % 60
    )
}

fn format_stat_line(
    fmt: &str,
    printf: bool,
    details: &StatDetails,
    display_name: &str,
    meta: Option<&fs::Metadata>,
    is_symlink: bool,
) -> String {
    // `meta == None` is the virtual null device (`/dev/null`, `NUL`): an empty
    // world-writable character device, reported without touching the host FS.
    let (len, is_dir, is_file, readonly) = match meta {
        Some(m) => (m.len(), m.is_dir(), m.is_file(), m.permissions().readonly()),
        None => (0, false, false, false),
    };
    let timestamp = |f: fn(&fs::Metadata) -> std::io::Result<SystemTime>| {
        meta.and_then(|m| f(m).ok())
            .map_or(0, |time| match time.duration_since(UNIX_EPOCH) {
                Ok(d) => d.as_nanos() as i128,
                Err(e) => -(e.duration().as_nanos() as i128),
            })
    };
    static ACCOUNT: std::sync::OnceLock<Option<(u32, u32, String)>> = std::sync::OnceLock::new();
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.next() {
                Some('%') => out.push('%'),
                Some('s') => out.push_str(&len.to_string()),
                Some('n') => out.push_str(display_name),
                Some('N') => {
                    out.push('\'');
                    out.push_str(display_name);
                    out.push('\'');
                }
                Some('F') => {
                    let desc = if meta.is_none() {
                        "character special file"
                    } else if is_symlink {
                        "symbolic link"
                    } else if is_dir {
                        "directory"
                    } else if is_file && len == 0 {
                        "regular empty file"
                    } else if is_file {
                        "regular file"
                    } else {
                        "other"
                    };
                    out.push_str(desc);
                }
                Some(c @ ('x' | 'X' | 'y' | 'Y' | 'w' | 'W' | 'z' | 'Z')) => {
                    let ns = match c {
                        'x' | 'X' => timestamp(fs::Metadata::accessed),
                        'y' | 'Y' => timestamp(fs::Metadata::modified),
                        'w' | 'W' => timestamp(fs::Metadata::created),
                        _ => details.change_ns,
                    };
                    out.push_str(&stat_timestamp(ns, c.is_ascii_lowercase()));
                }
                Some('b') => out.push_str(&details.blocks.to_string()),
                Some('B') => out.push_str("1024"),
                Some('d') => out.push_str(&details.device.to_string()),
                Some('D') => out.push_str(&format!("{:x}", details.device)),
                Some('i') => out.push_str(&details.inode.to_string()),
                Some('h') => out.push_str(&details.links.to_string()),
                Some('o') => out.push_str("65536"),
                Some('t') => out.push(if meta.is_none() { '1' } else { '0' }),
                Some('T') => out.push(if meta.is_none() { '3' } else { '0' }),
                Some(c @ ('u' | 'g' | 'U' | 'G')) => {
                    if let Some((uid, gid, user)) = ACCOUNT.get_or_init(stat_account) {
                        match c {
                            'u' => out.push_str(&uid.to_string()),
                            'g' => out.push_str(&gid.to_string()),
                            'U' => out.push_str(user),
                            _ => out.push_str("UNKNOWN"),
                        }
                    } else {
                        out.push_str("UNKNOWN");
                    }
                }
                Some('a') => {
                    let mode = if meta.is_none() {
                        "666"
                    } else if readonly {
                        "444"
                    } else if is_dir {
                        "755"
                    } else {
                        "644"
                    };
                    out.push_str(mode);
                }
                Some('A') => {
                    let perm = if meta.is_none() {
                        "crw-rw-rw-"
                    } else if is_symlink {
                        "lrwxrwxrwx"
                    } else if is_dir {
                        if readonly {
                            "dr-xr-xr-x"
                        } else {
                            "drwxr-xr-x"
                        }
                    } else if readonly {
                        "-r--r--r--"
                    } else {
                        "-rw-r--r--"
                    };
                    out.push_str(perm);
                }
                _ => unreachable!("stat format checked before reading files"),
            }
        } else if printf && ch == '\\' {
            push_printf_escape(&mut out, &mut chars, false);
        } else {
            out.push(ch);
        }
    }
    if !printf {
        out.push('\n');
    }
    out
}

pub(crate) fn run_stat_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("stat", STAT_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            PosixArgParser::format_usage(
                "stat",
                "[OPTIONS] FILE...",
                "Display file or directory metadata.",
                STAT_SPECS,
            ),
            String::new(),
        );
    }
    let show_lines = parsed.has("lines");
    if let Some(msg) = stat_unsupported_format(&parsed) {
        return (1, String::new(), format!("{msg}\n"));
    }
    let printf = parsed.has("printf");
    let custom_fmt = parsed
        .last_str("printf")
        .or_else(|| parsed.last_str("format"))
        .map(str::to_string);
    let need_details = custom_fmt.as_ref().is_some_and(|fmt| {
        ["%i", "%d", "%D", "%h", "%b", "%z", "%Z"]
            .iter()
            .any(|spec| fmt.contains(spec))
    });
    let paths = parsed.into_positionals();
    if paths.is_empty() {
        return (1, String::new(), "stat: missing operand\n".to_string());
    }
    let mut code = 0;
    let mut out = String::new();
    let mut err = String::new();
    for p in paths {
        if crate::shell::fence::is_null_device(&p) {
            // Never `symlink_metadata("NUL")` (`os error 1`) or fence-join it.
            match custom_fmt {
                Some(ref fmt) => {
                    let null = StatDetails {
                        inode: (1 << 16) | 3,
                        links: 1,
                        ..Default::default()
                    };
                    out.push_str(&format_stat_line(fmt, printf, &null, &p, None, false));
                }
                None if show_lines => out.push_str(&format!("{p}\tchar\t0\t0 lines\n")),
                None => out.push_str(&format!("{p}\tchar\t0 bytes\n")),
            }
            continue;
        }
        let full = match ctx.resolve_path(cwd, &p, PathAccess::Read) {
            Ok(f) => f,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        let is_symlink = fs::symlink_metadata(&full)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        match fs::metadata(&full) {
            Ok(meta) => {
                if let Some(ref fmt) = custom_fmt {
                    let details = if need_details {
                        match stat_details(&full) {
                            Ok(info) => info,
                            Err(e) => {
                                err.push_str(&format!("stat: {p}: {e}\n"));
                                code = 1;
                                continue;
                            }
                        }
                    } else {
                        StatDetails::default()
                    };
                    out.push_str(&format_stat_line(
                        fmt,
                        printf,
                        &details,
                        &p,
                        Some(&meta),
                        is_symlink,
                    ));
                } else {
                    let kind = if meta.is_dir() {
                        "dir"
                    } else if meta.is_file() {
                        "file"
                    } else {
                        "other"
                    };
                    if show_lines && meta.is_file() {
                        let lines = workspace_cache::global()
                            .read_file_verified(&full)
                            .map(|b| {
                                if b.is_empty() {
                                    0
                                } else {
                                    let nl = memchr::memchr_iter(b'\n', &b).count();
                                    if b.ends_with(b"\n") { nl } else { nl + 1 }
                                }
                            })
                            .unwrap_or(0);
                        out.push_str(&format!("{p}\t{kind}\t{}\t{lines} lines\n", meta.len()));
                    } else {
                        out.push_str(&format!("{p}\t{kind}\t{} bytes\n", meta.len()));
                    }
                }
            }
            Err(e) => {
                err.push_str(&format!("stat: {p}: {e}\n"));
                code = 1;
            }
        }
    }
    (code, out, err)
}

pub struct DuCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for DuCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                let (c, out, err) = run_du_sync(&args, &cwd, &ctx);
                pipe_bytes(&mut stdout, &mut stderr, out.as_bytes(), err.as_bytes());
                c
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(crate) const DU_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("summarize", Some('s'), Some("summarize")),
    FlagSpec::flag("human", Some('h'), Some("human-readable")),
    FlagSpec::usize_range("max_depth", Some('d'), Some("max-depth"), 0, usize::MAX),
    FlagSpec::flag("help", None, Some("help")),
];

fn normalize_drive_upper_str(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let mut out = String::with_capacity(s.len());
        out.push((b[0] as char).to_ascii_uppercase());
        out.push_str(&s[1..]);
        out
    } else {
        s.to_string()
    }
}

fn normalize_drive_upper_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    let norm = normalize_drive_upper_str(&s);
    if norm == s.as_ref() {
        p.to_path_buf()
    } else {
        PathBuf::from(norm)
    }
}

/// Sizes as `du -h` and `sort -h` write them: `4.2K`, `35M`, `8.5G`, rounded up.
fn gnu_human_size(bytes: u64) -> String {
    let mut size = bytes as f64;
    let mut unit = "";
    for next in ["K", "M", "G", "T"] {
        if size.ceil() < 1024.0 {
            break;
        }
        size /= 1024.0;
        unit = next;
    }
    let tenths = (size * 10.0).ceil() / 10.0;
    match unit.is_empty() || tenths >= 10.0 {
        true => format!("{}{unit}", size.ceil()),
        false => format!("{tenths:.1}{unit}"),
    }
}

pub(crate) fn run_du_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("du", DU_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            PosixArgParser::format_usage(
                "du",
                "[OPTIONS] [PATH...]",
                "Estimate file and directory space usage.",
                DU_SPECS,
            ),
            String::new(),
        );
    }
    let summarize = parsed.has("summarize");
    let human = parsed.has("human");
    let max_depth = parsed.last_usize("max_depth");
    let mut paths = parsed.into_positionals();
    if paths.is_empty() {
        paths.push(".".to_string());
    }

    let mut out = String::new();
    let mut err = String::new();
    let mut code = 0;
    for p in paths {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return (124, String::new(), String::new());
        }
        let root_raw = match ctx.resolve_path(cwd, &p, PathAccess::Read) {
            Ok(r) => r,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        let root = normalize_drive_upper_path(&root_raw);
        let p_disp = normalize_drive_upper_str(&p.replace('\\', "/"));
        let meta = match fs::metadata(&root) {
            Ok(m) => m,
            Err(e) => {
                err.push_str(&format!("du: {p}: {e}\n"));
                code = 1;
                continue;
            }
        };
        if !meta.is_dir() {
            let sz = meta.len();
            let disp = if human {
                gnu_human_size(sz)
            } else {
                format!("{}", sz.div_ceil(1024))
            };
            out.push_str(&format!("{disp}\t{p_disp}\n"));
            continue;
        }

        // One serial, depth-first pass. `total` is the running byte count of every file seen
        // so far; each directory that will be printed is pushed on `open` with the count at
        // the moment the walk entered it, so its own size is `total - start` when the walk
        // leaves it (the first entry at the same or a shallower depth). Nothing is re-added
        // per ancestor, and only printed directories are tracked.
        let summary_only = summarize || max_depth == Some(0);
        let mut total = 0u64;
        let mut rows: Vec<(PathBuf, u64)> = Vec::new();
        let mut open: Vec<(PathBuf, u64)> = Vec::new();
        for entry in WalkBuilder::new(&root).standard_filters(false).build() {
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return (124, String::new(), String::new());
            }
            // An unreadable directory or entry is reported and costs exit code 1, but the
            // walk keeps going so the readable part still gets (partial) totals.
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    err.push_str(&format!("du: {e}\n"));
                    code = 1;
                    continue;
                }
            };
            if ctx.root.is_some()
                && entry.path_is_symlink()
                && ctx
                    .resolve_path(cwd, &entry.path().to_string_lossy(), PathAccess::Read)
                    .is_err()
            {
                continue;
            }
            if !summary_only {
                while open.len() > entry.depth() {
                    let Some((dir, start)) = open.pop() else {
                        break;
                    };
                    rows.push((dir, total - start));
                }
                if entry.file_type().is_some_and(|t| t.is_dir())
                    && max_depth.is_none_or(|limit| entry.depth() <= limit)
                {
                    open.push((entry.path().to_path_buf(), total));
                }
            }
            if entry.file_type().is_some_and(|t| t.is_file()) {
                match entry.metadata() {
                    Ok(m) => total += m.len(),
                    Err(e) => {
                        err.push_str(&format!("du: {e}\n"));
                        code = 1;
                    }
                }
            }
        }
        if summary_only {
            rows.push((root, total));
        } else {
            rows.extend(open.into_iter().map(|(dir, start)| (dir, total - start)));
            rows.sort_by(|a, b| a.0.cmp(&b.0));
        }
        for (dir, sz) in rows {
            let disp = if human {
                gnu_human_size(sz)
            } else {
                format!("{}", sz.div_ceil(1024))
            };
            let label = if summarize {
                p_disp.clone()
            } else {
                normalize_drive_upper_str(&format_path_display(cwd, &dir))
            };
            let label = if label.is_empty() {
                "."
            } else {
                label.as_str()
            };
            out.push_str(&format!("{disp}\t{label}\n"));
        }
    }
    (code, out, err)
}

pub struct PathUtilCommand {
    pub(crate) ctx: ExecCtx,
    pub kind: PathUtilKind,
}

#[derive(Clone, Copy)]
pub enum PathUtilKind {
    Basename,
    Dirname,
    Realpath,
}

pub(crate) fn exec_blocking_triple<F>(
    context: ShellCommandContext,
    f: F,
) -> LocalBoxFuture<'static, ExecuteResult>
where
    F: FnOnce() -> (i32, String, String) + Send + 'static,
{
    let mut stdout = context.stdout;
    let mut stderr = context.stderr;
    async move {
        let code = tokio::task::spawn_blocking(move || {
            let (c, out, err) = f();
            pipe_bytes(&mut stdout, &mut stderr, out.as_bytes(), err.as_bytes());
            c
        })
        .await
        .unwrap_or(1);
        ExecuteResult::from_exit_code(code)
    }
    .boxed_local()
}

impl ShellCommand for PathUtilCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let kind = self.kind;
        let ctx = self.ctx.clone();
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        exec_blocking_triple(context, move || run_path_util_sync(kind, &args, &cwd, &ctx))
    }
}

pub(crate) const PATH_UTIL_SPECS: &[FlagSpec] = &[FlagSpec::flag("help", Some('h'), Some("help"))];

pub(crate) fn run_path_util_sync(
    kind: PathUtilKind,
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> (i32, String, String) {
    let cmd_name = match kind {
        PathUtilKind::Basename => "basename",
        PathUtilKind::Dirname => "dirname",
        PathUtilKind::Realpath => "realpath",
    };
    let parsed = match PosixArgParser::parse(cmd_name, PATH_UTIL_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    if parsed.has("help") {
        let (synopsis, desc) = match kind {
            PathUtilKind::Basename => ("NAME [SUFFIX]", "Strip directory and optional suffix from filenames."),
            PathUtilKind::Dirname => ("NAME", "Strip last component from file name."),
            PathUtilKind::Realpath => ("PATH", "Print the resolved canonical path."),
        };
        return (
            0,
            PosixArgParser::format_usage(cmd_name, synopsis, desc, PATH_UTIL_SPECS),
            String::new(),
        );
    }
    let positional = parsed.into_positionals();
    let Some(raw) = positional.first() else {
        return (1, String::new(), "missing path operand\n".to_string());
    };
    if positional.len() > 1 && !matches!(kind, PathUtilKind::Basename) {
        let mut all = (0, String::new(), String::new());
        for path in &positional {
            let one = ["--".to_string(), path.clone()];
            let (code, out, err) = run_path_util_sync(kind, &one, cwd, ctx);
            all.0 = all.0.max(code);
            all.1.push_str(&out);
            all.2.push_str(&err);
        }
        return all;
    }
    let norm = raw.replace('\\', "/");
    match kind {
        PathUtilKind::Basename => {
            let mut b = Path::new(&norm)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or(norm);
            if let Some(suffix) = positional.get(1) {
                if b.len() > suffix.len() && b.ends_with(suffix.as_str()) {
                    b.truncate(b.len() - suffix.len());
                }
            }
            (0, format!("{b}\n"), String::new())
        }
        PathUtilKind::Dirname => {
            let trimmed = norm.trim_end_matches('/');
            let d = if norm.starts_with('/') && trimmed.is_empty() {
                "/".to_string()
            } else if norm.as_bytes().first().is_some_and(|b| b.is_ascii_alphabetic())
                && norm.as_bytes().get(1) == Some(&b':')
                && (norm.len() == 2 || norm[2..].bytes().all(|b| b == b'/'))
            {
                format!("{}/", &norm[..2])
            } else {
                Path::new(&norm)
                    .parent()
                    .map(|p| {
                        let s = p.to_string_lossy().into_owned();
                        if s.is_empty() { ".".to_string() } else { s }
                    })
                    .unwrap_or_else(|| ".".to_string())
            };
            (0, format!("{d}\n"), String::new())
        }
        PathUtilKind::Realpath if raw.is_empty() => {
            (1, String::new(), "realpath: '': No such file or directory\n".to_string())
        }
        PathUtilKind::Realpath => match ctx.resolve_path(cwd, raw, PathAccess::Read) {
            Ok(resolved) => {
                let canonical = crate::shell::canonicalize_clean(&resolved).unwrap_or(resolved);
                if let Some(ref r) = ctx.root {
                    if let Err(msg) = crate::shell::check_path_within_root_access(r, &canonical, PathAccess::Read) {
                        return (1, String::new(), format!("{msg}\n"));
                    }
                }
                (
                    0,
                    format!("{}\n", canonical.to_string_lossy().replace('\\', "/")),
                    String::new(),
                )
            }
            Err(msg) => (1, String::new(), format!("{msg}\n")),
        },
    }
}

pub struct TouchCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for TouchCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        exec_blocking_triple(context, move || run_touch_sync(&args, &cwd, &ctx))
    }
}

pub(crate) const TOUCH_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("no_create", Some('c'), Some("no-create")),
    FlagSpec::flag("access", Some('a'), None),
    FlagSpec::flag("modify", Some('m'), None),
    FlagSpec::str("stamp", Some('t'), None),
    FlagSpec::str("date", Some('d'), Some("date")),
    FlagSpec::str("reference", Some('r'), Some("reference")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

/// `[[CC]YY]MMDDhhmm[.ss]` as a date that [`parse_date_text`] reads.
fn touch_stamp(stamp: &str) -> Option<String> {
    let (digits, secs) = stamp.split_once('.').unwrap_or((stamp, "00"));
    let year = match digits.len() {
        12 => digits[..4].to_string(),
        10 if digits < "69" => format!("20{}", &digits[..2]),
        10 => format!("19{}", &digits[..2]),
        8 => utc_ymdhms_from_secs(unix_now()).0.to_string(),
        _ => return None,
    };
    let rest = &digits[digits.len() - 8..];
    let is_number = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    (is_number(digits) && secs.len() == 2 && is_number(secs)).then(|| {
        let (month, day, hour, minute) = (&rest[..2], &rest[2..4], &rest[4..6], &rest[6..]);
        format!("{year}-{month}-{day} {hour}:{minute}:{secs}")
    })
}

fn unix_now() -> i64 {
    let now = SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs() as i64)
}

/// A date that only the real `touch` can read.
pub(crate) fn touch_unknown_date(parsed: &crate::args::ParsedArgs) -> Option<String> {
    let text = parsed.last_str("date").filter(|_| !parsed.has("stamp"))?;
    let known = text.contains(crate::shell::RUN_TIME_ARG)
        || parse_date_text(text, unix_now(), false).is_some();
    (!known).then(|| format!("touch: unsupported date '{text}'"))
}

/// The time `touch` gives its files, unless that is now.
fn touch_time(
    parsed: &crate::args::ParsedArgs,
    cwd: &Path,
    ctx: &ExecCtx,
) -> Result<Option<SystemTime>, String> {
    let stamp = parsed.last_str("stamp");
    let text = match (stamp, parsed.last_str("date"), parsed.last_str("reference")) {
        (Some(stamp), _, _) => touch_stamp(stamp),
        (None, Some(text), _) => Some(text.to_string()),
        (None, None, Some(file)) => {
            let path = ctx.resolve_path(cwd, file, PathAccess::Read)?;
            let time = std::fs::metadata(path).and_then(|m| m.modified());
            return time
                .map(Some)
                .map_err(|e| format!("touch: failed to get attributes of '{file}': {e}"));
        }
        (None, None, None) => return Ok(None),
    };
    let secs = text.and_then(|text| parse_date_text(&text, unix_now(), false));
    let given = stamp.or(parsed.last_str("date")).unwrap_or_default();
    let secs = secs.ok_or_else(|| format!("touch: invalid date format '{given}'"))?;
    let base = std::time::UNIX_EPOCH;
    let span = std::time::Duration::from_secs(secs.unsigned_abs());
    Ok(if secs < 0 {
        base.checked_sub(span)
    } else {
        base.checked_add(span)
    })
}

pub(crate) fn run_touch_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("touch", TOUCH_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            PosixArgParser::format_usage(
                "touch",
                "[OPTIONS] FILE...",
                "Update file or directory timestamps or create empty files.",
                TOUCH_SPECS,
            ),
            String::new(),
        );
    }
    let no_create = parsed.has("no_create");
    let given = match touch_time(&parsed, cwd, ctx) {
        Ok(time) => time,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    let both = parsed.has("access") == parsed.has("modify");
    let mut times = std::fs::FileTimes::new();
    let time = given.unwrap_or_else(SystemTime::now);
    if both || parsed.has("modify") {
        times = times.set_modified(time);
    }
    if both || parsed.has("access") {
        times = times.set_accessed(time);
    }
    let files = parsed.into_positionals();
    if files.is_empty() {
        return (1, String::new(), "touch: missing file operand\n".to_string());
    }
    let mut code = 0;
    let mut err = String::new();
    for a in files {
        // One shared resolver decides what a write target is: it applies the `--root` fence
        // and refuses NTFS streams and reserved device names, while still letting an existing
        // directory (`touch dir/`) and the null device through.
        let target = match resolve_safe_write_target(
            &a,
            cwd,
            ctx.root.as_deref(),
            DirTargetPolicy::AllowExisting,
            NullDevicePolicy::AllowSink,
        ) {
            Ok(t) => t,
            Err(msg) => {
                err.push_str(&write_target_err("touch", &msg));
                err.push('\n');
                code = 1;
                continue;
            }
        };
        let clean = match target {
            ResolvedWriteTarget::File(path) => path,
            // `/dev/null`, `/dev/stdout` and `/dev/stderr` have no timestamp to update and
            // nothing to create: touching them succeeds without doing anything.
            ResolvedWriteTarget::NullSink
            | ResolvedWriteTarget::Stdout
            | ResolvedWriteTarget::Stderr => continue,
        };
        if !clean.exists() {
            if no_create {
                continue;
            }
            if raw_implies_dir_target(&a) {
                err.push_str(&format!("touch: cannot touch '{a}': No such file or directory\n"));
                code = 1;
                continue;
            }
            let created = OpenOptions::new().create(true).write(true).truncate(false).open(&clean);
            if let Err(e) = created {
                err.push_str(&format!("touch: {a}: {e}\n"));
                code = 1;
                continue;
            }
            if given.is_none() {
                workspace_cache::global().invalidate_file_mutation(&clean, true);
                continue;
            }
        }
        if let Err(e) = set_file_times(&clean, times) {
            err.push_str(&format!("touch: {a}: {e}\n"));
            code = 1;
        }
        workspace_cache::global().invalidate_file_mutation(&clean, true);
    }
    (code, String::new(), err)
}

pub struct PrintfCommand {
    pub stats: Arc<ExecStats>,
}

impl ShellCommand for PrintfCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let printed = run_printf_sync(&args);
        let stdout = context.stdout;
        let stderr = context.stderr;
        async move {
            write_pipes_async(stdout, stderr, printed.out, printed.err.into_bytes()).await;
            ExecuteResult::from_exit_code(printed.code)
        }
        .boxed_local()
    }
}

const PRINTF_SPECS: &[FlagSpec] = &[FlagSpec::flag("help", Some('h'), Some("help"))];

pub(crate) fn run_printf_sync(args: &[String]) -> crate::printf::Printed {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        return crate::printf::Printed {
            code: 0,
            out: PosixArgParser::format_usage(
                "printf",
                "FORMAT [ARGUMENT...]",
                "Format and print data.",
                PRINTF_SPECS,
            )
            .into_bytes(),
            err: String::new(),
        };
    }
    crate::printf::run_command(args)
}

fn parse_printf_i64(val: &str) -> i64 {
    let t = val.trim();
    if let Some(rest) = t.strip_prefix('\'').or_else(|| t.strip_prefix('"')) {
        return rest.chars().next().map(|c| c as i64).unwrap_or(0);
    }
    if let Ok(n) = t.parse::<i64>() {
        return n;
    }
    if let Ok(u) = t.parse::<u64>() {
        return u as i64;
    }
    let (neg, body) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        if let Ok(u) = u64::from_str_radix(hex, 16) {
            return if neg { (u as i64).wrapping_neg() } else { u as i64 };
        }
    }
    t.parse::<f64>().unwrap_or(0.0) as i64
}

fn parse_printf_u64(val: &str) -> u64 {
    let t = val.trim();
    if let Some(rest) = t.strip_prefix('\'').or_else(|| t.strip_prefix('"')) {
        return rest.chars().next().map(|c| c as u64).unwrap_or(0);
    }
    if let Ok(u) = t.parse::<u64>() {
        return u;
    }
    if let Ok(n) = t.parse::<i64>() {
        return n as u64;
    }
    let (neg, body) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        if let Ok(u) = u64::from_str_radix(hex, 16) {
            return if neg { u.wrapping_neg() } else { u };
        }
    }
    t.parse::<f64>().unwrap_or(0.0).max(0.0) as u64
}

fn apply_int_precision(digits: String, prec: Option<usize>) -> String {
    let Some(p) = prec else {
        return digits;
    };
    if p == 0 && digits == "0" {
        return String::new();
    }
    let p = p.min(MAX_FMT_WIDTH);
    if digits.len() < p {
        format!("{}{digits}", "0".repeat(p - digits.len()))
    } else {
        digits
    }
}

fn decode_printf_hex(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    max_digits: usize,
) -> Option<u32> {
    let mut val = 0u32;
    let mut count = 0usize;
    while count < max_digits {
        let Some(&hc) = chars.peek() else { break };
        let Some(d) = hc.to_digit(16) else { break };
        chars.next();
        val = val.saturating_mul(16).saturating_add(d);
        count += 1;
    }
    (count > 0).then_some(val)
}

fn decode_octal_byte(
    first: char,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    is_b_spec: bool,
) -> u32 {
    let extra = if is_b_spec && first == '0' { 3 } else { 2 };
    let mut val = (first as u8 - b'0') as u32;
    for _ in 0..extra {
        if let Some(&nd @ '0'..='7') = chars.peek() {
            chars.next();
            val = val * 8 + (nd as u8 - b'0') as u32;
        } else {
            break;
        }
    }
    val & 0xFF
}

/// Pushes the byte written by a `\xHH` / `\ddd` escape. A run of such escapes that spells
/// one valid UTF-8 sequence (e.g. `\xc3\xa9` or `\303\251`) becomes that character, matching
/// POSIX/bash `printf` and `awk`; anything else keeps the one-char-per-byte fallback.
fn push_byte_escape_run(
    out: &mut String,
    first: u32,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    is_b_spec: bool,
) {
    let seq_len = match first {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 1,
    };
    if seq_len > 1 {
        let mut ahead = chars.clone();
        let mut buf = [first as u8, 0, 0, 0];
        let mut len = 1;
        while len < seq_len && ahead.next() == Some('\\') {
            let byte = match ahead.next() {
                Some('x') => decode_printf_hex(&mut ahead, 2),
                Some(d @ '0'..='7') => Some(decode_octal_byte(d, &mut ahead, is_b_spec)),
                _ => None,
            };
            match byte {
                Some(b @ 0x80..=0xBF) => {
                    buf[len] = b as u8;
                    len += 1;
                }
                _ => break,
            }
        }
        if len == seq_len {
            if let Ok(s) = std::str::from_utf8(&buf[..len]) {
                out.push_str(s);
                *chars = ahead;
                return;
            }
        }
    }
    if let Some(c) = char::from_u32(first) {
        out.push(c);
    }
}

fn push_printf_escape(
    out: &mut String,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    is_b_spec: bool,
) -> bool {
    match chars.next() {
        Some('n') => out.push('\n'),
        Some('t') => out.push('\t'),
        Some('r') => out.push('\r'),
        Some('\\') => out.push('\\'),
        Some('"') => out.push('"'),
        Some('\'') => out.push('\''),
        Some('a') => out.push('\x07'),
        Some('b') => out.push('\x08'),
        Some('e') | Some('E') => out.push('\x1b'),
        Some('f') => out.push('\x0c'),
        Some('v') => out.push('\x0b'),
        Some('c') if is_b_spec => return true,
        Some('x') => {
            if let Some(v) = decode_printf_hex(chars, 2) {
                push_byte_escape_run(out, v, chars, is_b_spec);
            } else {
                out.push_str("\\x");
            }
        }
        Some('u') => {
            if let Some(v) = decode_printf_hex(chars, 4) {
                if let Some(c) = char::from_u32(v) {
                    out.push(c);
                }
            } else {
                out.push_str("\\u");
            }
        }
        Some('U') => {
            if let Some(v) = decode_printf_hex(chars, 8) {
                if let Some(c) = char::from_u32(v) {
                    out.push(c);
                }
            } else {
                out.push_str("\\U");
            }
        }
        Some(d @ '0'..='7') => {
            let val = decode_octal_byte(d, chars, is_b_spec);
            push_byte_escape_run(out, val, chars, is_b_spec);
        }
        Some(o) => {
            if is_b_spec {
                out.push('\\');
            }
            out.push(o);
        }
        None => out.push('\\'),
    }
    false
}

fn unescape_printf_b_arg(arg: &str) -> (String, bool) {
    let mut out = String::with_capacity(arg.len());
    let mut chars = arg.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if push_printf_escape(&mut out, &mut chars, true) {
                return (out, true);
            }
        } else {
            out.push(ch);
        }
    }
    (out, false)
}

fn format_printf_arg_padded(rendered: String, left_align: bool, zero_pad: bool, width: usize) -> String {
    let width = width.min(MAX_AWK_WIDTH);
    let char_len = rendered.chars().count();
    if width <= char_len {
        return rendered;
    }
    let pad = width - char_len;
    if left_align {
        format!("{rendered}{}", " ".repeat(pad))
    } else if zero_pad {
        if let Some(sign) = rendered.chars().next().filter(|c| matches!(c, '-' | '+' | ' ')) {
            format!("{sign}{}{}", "0".repeat(pad), &rendered[sign.len_utf8()..])
        } else if let Some(prefix) = rendered.get(..2).filter(|p| *p == "0x" || *p == "0X") {
            format!("{prefix}{}{}", "0".repeat(pad), &rendered[2..])
        } else {
            format!("{}{rendered}", "0".repeat(pad))
        }
    } else {
        format!("{}{rendered}", " ".repeat(pad))
    }
}

/// `awk`'s `printf`: the escapes are decoded already and the format is used once.
fn format_awk_printf(fmt: &str, args: &[String]) -> String {
    let mut out = String::new();
    let mut arg_idx = 0usize;
    let mut chars = fmt.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            if chars.peek() == Some(&'%') {
                chars.next();
                out.push('%');
                continue;
            }
            let mut left_align = false;
            let mut zero_pad = false;
            let mut plus_sign = false;
            let mut space_sign = false;
            let mut alt_form = false;
            while let Some(&f) = chars.peek() {
                match f {
                    '-' => left_align = true,
                    '0' => zero_pad = true,
                    '+' => plus_sign = true,
                    ' ' => space_sign = true,
                    '#' => alt_form = true,
                    _ => break,
                }
                chars.next();
            }
            if left_align {
                zero_pad = false;
            }
            let width: usize = if chars.peek() == Some(&'*') {
                chars.next();
                let w_arg = args.get(arg_idx).map(String::as_str).unwrap_or("0");
                arg_idx += 1;
                let w_val = parse_printf_i64(w_arg);
                if w_val < 0 {
                    left_align = true;
                    zero_pad = false;
                    w_val.unsigned_abs().min(MAX_AWK_WIDTH as u64) as usize
                } else {
                    (w_val as u64).min(MAX_AWK_WIDTH as u64) as usize
                }
            } else {
                let mut width_str = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_ascii_digit() {
                        width_str.push(c);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if width_str.is_empty() {
                    0
                } else {
                    width_str.parse::<usize>().unwrap_or(MAX_AWK_WIDTH).min(MAX_AWK_WIDTH)
                }
            };
            let mut prec: Option<usize> = None;
            if chars.peek() == Some(&'.') {
                chars.next();
                if chars.peek() == Some(&'*') {
                    chars.next();
                    let p_arg = args.get(arg_idx).map(String::as_str).unwrap_or("0");
                    arg_idx += 1;
                    let p_val = parse_printf_i64(p_arg);
                    if p_val >= 0 {
                        prec = Some((p_val as u64).min(MAX_FMT_WIDTH as u64) as usize);
                    }
                } else {
                    let mut prec_str = String::new();
                    while let Some(&c) = chars.peek() {
                        if c.is_ascii_digit() {
                            prec_str.push(c);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    let parsed_prec = if prec_str.is_empty() {
                        0
                    } else {
                        prec_str.parse::<usize>().unwrap_or(MAX_FMT_WIDTH).min(MAX_FMT_WIDTH)
                    };
                    prec = Some(parsed_prec);
                }
            }
            // Optional length modifiers like l/ll/h
            while let Some(&c) = chars.peek() {
                if matches!(c, 'l' | 'h' | 'z') {
                    chars.next();
                } else {
                    break;
                }
            }
            let kind = chars.next().unwrap_or('s');
            let val = args.get(arg_idx).map(String::as_str).unwrap_or("");
            arg_idx += 1;
            let int_zero_pad = zero_pad && prec.is_none();
            match kind {
                'd' | 'i' => {
                    let n = parse_printf_i64(val);
                    let digits = apply_int_precision(n.unsigned_abs().to_string(), prec);
                    let s = if n < 0 {
                        format!("-{digits}")
                    } else if plus_sign {
                        format!("+{digits}")
                    } else if space_sign {
                        format!(" {digits}")
                    } else {
                        digits
                    };
                    out.push_str(&format_printf_arg_padded(s, left_align, int_zero_pad, width));
                }
                'u' => {
                    let n = parse_printf_u64(val);
                    let digits = apply_int_precision(n.to_string(), prec);
                    out.push_str(&format_printf_arg_padded(digits, left_align, int_zero_pad, width));
                }
                'x' => {
                    let n = parse_printf_u64(val);
                    let digits = apply_int_precision(format!("{n:x}"), prec);
                    let raw = if alt_form && n != 0 {
                        format!("0x{digits}")
                    } else {
                        digits
                    };
                    out.push_str(&format_printf_arg_padded(raw, left_align, int_zero_pad, width));
                }
                'X' => {
                    let n = parse_printf_u64(val);
                    let digits = apply_int_precision(format!("{n:X}"), prec);
                    let raw = if alt_form && n != 0 {
                        format!("0X{digits}")
                    } else {
                        digits
                    };
                    out.push_str(&format_printf_arg_padded(raw, left_align, int_zero_pad, width));
                }
                'o' => {
                    let n = parse_printf_u64(val);
                    let digits = apply_int_precision(format!("{n:o}"), prec);
                    let raw = if alt_form && n != 0 && !digits.starts_with('0') {
                        format!("0{digits}")
                    } else {
                        digits
                    };
                    out.push_str(&format_printf_arg_padded(raw, left_align, int_zero_pad, width));
                }
                'f' | 'F' => {
                    let n = val.trim().parse::<f64>().unwrap_or(0.0);
                    let p = prec.unwrap_or(6);
                    let raw = format!("{n:.p$}");
                    let s = if !raw.starts_with('-') && plus_sign {
                        format!("+{raw}")
                    } else if !raw.starts_with('-') && space_sign {
                        format!(" {raw}")
                    } else {
                        raw
                    };
                    out.push_str(&format_printf_arg_padded(s, left_align, zero_pad, width));
                }
                'e' | 'E' => {
                    let n = val.trim().parse::<f64>().unwrap_or(0.0);
                    let raw = format!("{n:.*e}", prec.unwrap_or(6));
                    // C writes the exponent with a sign and at least two digits.
                    let (mantissa, exp) = raw.split_once('e').unwrap_or((&raw, "0"));
                    let exp = exp.parse::<i32>().unwrap_or(0);
                    let mut s = format!("{mantissa}e{exp:+03}");
                    if kind == 'E' {
                        s = s.to_uppercase();
                    }
                    if plus_sign && !s.starts_with('-') {
                        s.insert(0, '+');
                    }
                    out.push_str(&format_printf_arg_padded(s, left_align, zero_pad, width));
                }
                'q' => {
                    let quoted = quote_for_shell(val);
                    out.push_str(&format_printf_arg_padded(quoted, left_align, false, width));
                }
                'c' => {
                    let c_str = val.chars().next().map(|c| c.to_string()).unwrap_or_default();
                    out.push_str(&format_printf_arg_padded(c_str, left_align, false, width));
                }
                'b' => {
                    let (decoded, stop) = unescape_printf_b_arg(val);
                    let s = if let Some(p) = prec {
                        decoded.chars().take(p).collect::<String>()
                    } else {
                        decoded
                    };
                    out.push_str(&format_printf_arg_padded(s, left_align, false, width));
                    if stop {
                        return out;
                    }
                }
                _ => {
                    let s = if let Some(p) = prec {
                        val.chars().take(p).collect::<String>()
                    } else {
                        val.to_string()
                    };
                    out.push_str(&format_printf_arg_padded(s, left_align, false, width));
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub struct WhichCommand {
    pub stats: Arc<ExecStats>,
}

impl ShellCommand for WhichCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let env = context.state.env_vars().clone();
        exec_blocking_triple(context, move || run_which_sync(&args, &cwd, &env))
    }
}

const WHICH_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("all", Some('a'), Some("all")),
    FlagSpec::flag("silent", Some('s'), Some("silent")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_which_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("which", WHICH_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            PosixArgParser::format_usage(
                "which",
                "[OPTIONS] COMMAND...",
                "Locate a command as a built-in or on PATH.",
                WHICH_SPECS,
            ),
            String::new(),
        );
    }
    let all = parsed.has("all");
    let silent = parsed.has("silent");
    let names = parsed.into_positionals();
    let mut code = 0;
    let mut out = String::new();
    let mut err = String::new();
    for name in &names {
        let is_builtin = crate::shell::is_builtin_name(name);
        if all {
            let mut found = false;
            if is_builtin {
                found = true;
                if !silent {
                    out.push_str(&format!("{name}: fastsh built-in\n"));
                }
            }
            for p in runner_win::resolve_all_executables(std::ffi::OsStr::new(name), cwd, env) {
                found = true;
                if !silent {
                    out.push_str(&format!("{}\n", p.to_string_lossy().replace('\\', "/")));
                }
            }
            if !found {
                if !silent {
                    err.push_str(&format!("{name} not found\n"));
                }
                code = 1;
            }
        } else if is_builtin {
            if !silent {
                out.push_str(&format!("{name}: fastsh built-in\n"));
            }
        } else if let Ok(p) = runner_win::resolve_executable(std::ffi::OsStr::new(name), cwd, env) {
            if !silent {
                out.push_str(&format!("{}\n", p.to_string_lossy().replace('\\', "/")));
            }
        } else {
            if !silent {
                err.push_str(&format!("{name} not found\n"));
            }
            code = 1;
        }
    }
    (code, out, err)
}

pub struct EnvCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for EnvCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env_orig = context.state.env_vars().clone();
            let stdin_opt = if stdin_is_connected(&context.stdin) {
                Some(context.stdin)
            } else {
                None
            };
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_env_sync(&args, &cwd, &env_orig, &ctx, stdin_opt, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

const ENV_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("ignore_env", Some('i'), Some("ignore-environment")),
    FlagSpec::str("unset", Some('u'), Some("unset")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_env_sync(
    args: &[String],
    cwd: &Path,
    env_orig: &HashMap<std::ffi::OsString, std::ffi::OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse(
        "env",
        ENV_SPECS,
        args,
        ParseOptions {
            stop_at_first_positional: true,
            ..Default::default()
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 125;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "env",
            "[OPTIONS] [NAME=VALUE...] [COMMAND [ARG...]]",
            "Run a program in a modified environment or print environment variables.",
            ENV_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }
    let clear_env = parsed.has("ignore_env");
    let unsets: Vec<String> = parsed.strs("unset").into_iter().map(str::to_string).collect();
    let pos = parsed.into_positionals();
    let mut assigns: Vec<(String, String)> = Vec::new();
    let mut cmd_idx = pos.len();
    for (idx, a) in pos.iter().enumerate() {
        if let Some((k, v)) = a.split_once('=') {
            assigns.push((k.to_string(), v.to_string()));
        } else {
            cmd_idx = idx;
            break;
        }
    }

    let mut env_map: HashMap<std::ffi::OsString, std::ffi::OsString> = if clear_env {
        HashMap::new()
    } else {
        env_orig.clone()
    };
    for u in unsets {
        let stale: Vec<_> = env_map
            .keys()
            .filter(|k| k.to_string_lossy().eq_ignore_ascii_case(&u))
            .cloned()
            .collect();
        for k in stale {
            env_map.remove(&k);
        }
    }
    for (k, v) in assigns {
        let stale: Vec<_> = env_map
            .keys()
            .filter(|ek| ek.to_string_lossy().eq_ignore_ascii_case(&k))
            .cloned()
            .collect();
        for sk in stale {
            env_map.remove(&sk);
        }
        let v = crate::shell::to_native_env_value(&k, &v).into_owned();
        env_map.insert(k.into(), v.into());
    }

    if cmd_idx < pos.len() {
        let cmd_name = &pos[cmd_idx];
        let cmd_args = &pos[cmd_idx + 1..];
        let out = dispatch_nested_raw("env", cmd_name, cmd_args, cwd, &env_map, ctx, stdin);
        pipe_bytes(stdout, stderr, &out.stdout, &out.stderr);
        out.exit_code
    } else {
        let mut pairs: Vec<(String, String)> = env_map
            .iter()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned()))
            .collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = String::new();
        for (k, v) in pairs {
            out.push_str(&format!("{k}={v}\n"));
        }
        pipe_bytes(stdout, stderr, out.as_bytes(), b"");
        0
    }
}

// ============================================================================
// Zero-spawn POSIX helpers: `date`, `hostname`, `whoami`, `printenv`, `time`
// ============================================================================

#[derive(Clone, Copy)]
pub enum SysUtilKind {
    Date,
    Hostname,
    Whoami,
}

pub struct SysUtilCommand {
    pub(crate) ctx: ExecCtx,
    pub kind: SysUtilKind,
}

impl ShellCommand for SysUtilCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let kind = self.kind;
        let args = arg_strings(&context.args);
        let env_map = context.state.env_vars().clone();
        exec_blocking_triple(context, move || match kind {
            SysUtilKind::Date => run_date_sync(&args),
            SysUtilKind::Hostname => run_hostname_sync(&args, &env_map),
            SysUtilKind::Whoami => run_whoami_sync(&args, &env_map),
        })
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian civil date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Local UTC offset (seconds east of UTC) in effect at UTC epoch `secs`, via
/// the active Windows time zone (DST-aware for that instant).
#[cfg(windows)]
fn local_utc_offset_secs(secs: i64) -> Option<i32> {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::Time::SystemTimeToTzSpecificLocalTime;
    let (y, m, d, hour, min, sec) = utc_ymdhms_from_secs(secs);
    if !(1601..=30827).contains(&y) {
        return None;
    }
    let utc = SYSTEMTIME {
        wYear: y as u16,
        wMonth: m as u16,
        wDayOfWeek: 0,
        wDay: d as u16,
        wHour: hour as u16,
        wMinute: min as u16,
        wSecond: sec as u16,
        wMilliseconds: 0,
    };
    // SAFETY: both pointers reference valid stack `SYSTEMTIME`s for the whole
    // call; a null zone pointer selects the currently active time zone.
    let mut local: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let ok = unsafe { SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) } != 0;
    if !ok {
        return None;
    }
    let local_secs = days_from_civil(local.wYear as i64, local.wMonth as i64, local.wDay as i64)
        * 86_400
        + local.wHour as i64 * 3600
        + local.wMinute as i64 * 60
        + local.wSecond as i64;
    let off = local_secs - secs;
    // Real zones span UTC-12..UTC+14; anything else is a broken conversion.
    (off.abs() <= 18 * 3600).then_some(off as i32)
}

#[cfg(not(windows))]
fn local_utc_offset_secs(_secs: i64) -> Option<i32> {
    None
}

/// `UTC` for a zero offset, else `UTC+05:30` / `UTC-08:00`: whitespace-free
/// (unlike Windows zone display names) so `awk` field splitting stays stable.
fn utc_offset_label(offset_secs: i32) -> String {
    if offset_secs == 0 {
        return "UTC".to_string();
    }
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs = offset_secs.unsigned_abs();
    format!("UTC{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60)
}

/// Decomposes UTC epoch `secs` into local
/// `(year, month, day, hour, minute, second, utc_offset_secs, zone_label)`.
/// Shared by `date` and `ls -l`; falls back to UTC when the zone lookup fails.
pub(crate) fn local_ymdhms_from_secs(secs: i64) -> (i32, u32, u32, u32, u32, u32, i32, String) {
    let offset = local_utc_offset_secs(secs).unwrap_or(0);
    let (y, m, d, hour, min, sec) = utc_ymdhms_from_secs(secs + offset as i64);
    (
        y as i32,
        m as u32,
        d as u32,
        hour as u32,
        min as u32,
        sec as u32,
        offset,
        utc_offset_label(offset),
    )
}

const DATE_WEEKDAYS: [&str; 7] = [
    "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
];
const DATE_MONTHS: [&str; 12] = [
    "January", "February", "March", "April", "May", "June", "July", "August", "September",
    "October", "November", "December",
];

/// GNU `date` default output layout.
const DATE_DEFAULT_FMT: &str = "%a %b %e %H:%M:%S %Z %Y";

/// Formats `secs` with a `strftime` subset. Unknown `%X` specifiers are an
/// error (GNU would print something; echoing `%X` back silently lies).
fn format_date_pattern(fmt: &str, secs: i64, utc: bool) -> Result<String, String> {
    let (y, m, d, hour, min, sec, offset, zone) = if utc {
        let (y, m, d, h, mi, s) = utc_ymdhms_from_secs(secs);
        (y as i32, m as u32, d as u32, h as u32, mi as u32, s as u32, 0, "UTC".to_string())
    } else {
        local_ymdhms_from_secs(secs)
    };
    let days = days_from_civil(y as i64, m as i64, d as i64);
    let wday = (days + 4).rem_euclid(7) as usize; // 1970-01-01 was a Thursday
    let yday = days - days_from_civil(y as i64, 1, 1) + 1;
    let weekday = DATE_WEEKDAYS[wday];
    let month = DATE_MONTHS[(m as usize).clamp(1, 12) - 1];
    let off_sign = if offset < 0 { '-' } else { '+' };
    let off_abs = offset.unsigned_abs();
    let (off_h, off_m) = (off_abs / 3600, (off_abs % 3600) / 60);
    let hour12 = if hour % 12 == 0 { 12 } else { hour % 12 };

    let mut out = String::with_capacity(fmt.len() + 16);
    let mut chars = fmt.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('Y') => out.push_str(&format!("{y:04}")),
            Some('y') => out.push_str(&format!("{:02}", y.rem_euclid(100))),
            Some('C') => out.push_str(&format!("{:02}", y.div_euclid(100))),
            Some('m') => out.push_str(&format!("{m:02}")),
            Some('d') => out.push_str(&format!("{d:02}")),
            Some('e') => out.push_str(&format!("{d:>2}")),
            Some('j') => out.push_str(&format!("{yday:03}")),
            Some('H') => out.push_str(&format!("{hour:02}")),
            Some('I') => out.push_str(&format!("{hour12:02}")),
            Some('M') => out.push_str(&format!("{min:02}")),
            Some('S') => out.push_str(&format!("{sec:02}")),
            Some('p') => out.push_str(if hour < 12 { "AM" } else { "PM" }),
            Some('s') => out.push_str(&secs.to_string()),
            Some('F') => out.push_str(&format!("{y:04}-{m:02}-{d:02}")),
            Some('D') => out.push_str(&format!("{m:02}/{d:02}/{:02}", y.rem_euclid(100))),
            Some('T') => out.push_str(&format!("{hour:02}:{min:02}:{sec:02}")),
            Some('R') => out.push_str(&format!("{hour:02}:{min:02}")),
            Some('a') => out.push_str(&weekday[..3]),
            Some('A') => out.push_str(weekday),
            Some('b') | Some('h') => out.push_str(&month[..3]),
            Some('B') => out.push_str(month),
            Some('u') => out.push_str(&(if wday == 0 { 7 } else { wday }).to_string()),
            Some('w') => out.push_str(&wday.to_string()),
            Some('Z') => out.push_str(&zone),
            Some('z') => out.push_str(&format!("{off_sign}{off_h:02}{off_m:02}")),
            Some(':') if chars.clone().next() == Some('z') => {
                chars.next();
                out.push_str(&format!("{off_sign}{off_h:02}:{off_m:02}"));
            }
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some(other) => {
                return Err(format!("date: unsupported format specifier '%{other}'"));
            }
            None => out.push('%'),
        }
    }
    Ok(out)
}

/// Seconds since the epoch of a civil time, in UTC or in the local time zone.
fn epoch_from_civil(utc: bool, (y, m, d): (i64, i64, i64), day_secs: i64) -> i64 {
    // Months and days out of range carry over, like in `mktime`.
    let (y, m) = (y + (m - 1).div_euclid(12), (m - 1).rem_euclid(12) + 1);
    let naive = (days_from_civil(y, m, 1) + d - 1) * 86_400 + day_secs;
    if utc {
        return naive;
    }
    let offset = |at: i64| local_ymdhms_from_secs(at).6 as i64;
    naive - offset(naive - offset(naive))
}

/// Reads the date of `date -d`: `@N`, `now`, `today`, `yesterday`, `tomorrow`, ISO dates with
/// an optional time and zone, and steps such as `3 days ago`, `+1 week` or `last month`.
fn parse_date_text(text: &str, now: i64, mut utc: bool) -> Option<i64> {
    let text = text.trim();
    if let Some(secs) = text.strip_prefix('@') {
        return secs.parse().ok();
    }
    let civil = |at: i64, utc: bool| -> ((i64, i64, i64), i64) {
        let at = if utc {
            at
        } else {
            at + local_ymdhms_from_secs(at).6 as i64
        };
        let (y, m, d, h, mi, s) = utc_ymdhms_from_secs(at);
        let clock = h * 3600 + mi * 60 + s;
        ((y, m, d), clock)
    };
    let (mut day, mut clock) = civil(now, utc);
    let lower = text.to_ascii_lowercase();
    let mut words: Vec<&str> = lower.split_whitespace().collect();
    let mut extra_secs = 0i64;
    let first = words.first().copied()?;
    let (date, time) = match first.split_once('t') {
        Some((date, time)) if date.len() == 10 => (date, Some(time)),
        _ => (first, None),
    };
    if date.len() == 10 && date.as_bytes()[4] == b'-' && date.as_bytes()[7] == b'-' {
        let mut parts = date.split('-').map(|p| p.parse::<i64>());
        day = (
            parts.next()?.ok()?,
            parts.next()?.ok()?,
            parts.next()?.ok()?,
        );
        if !(1..=12).contains(&day.1) || !(1..=31).contains(&day.2) {
            return None;
        }
        words.remove(0);
        clock = 0;
        let spaced = time.is_none() && words.first().is_some_and(|w| w.contains(':'));
        let time = if spaced { Some(words.remove(0)) } else { time };
        if let Some(time) = time {
            let split = time.find(['z', '+', '-']).unwrap_or(time.len());
            let (hms, mut zone) = time.split_at(split);
            if zone.is_empty() && matches!(words.first(), Some(&("utc" | "gmt" | "z"))) {
                words.remove(0);
                zone = "z";
            }
            let hms = hms.split('.').next()?;
            let parts: Option<Vec<i64>> = hms.split(':').map(|p| p.parse().ok()).collect();
            clock = match parts?[..] {
                [h @ 0..=23, m @ 0..=59] => h * 3600 + m * 60,
                [h @ 0..=23, m @ 0..=59, s @ 0..=60] => h * 3600 + m * 60 + s,
                _ => return None,
            };
            if !zone.is_empty() {
                utc = true;
                let digits: String = zone.chars().filter(char::is_ascii_digit).collect();
                let offset = match digits.len() {
                    0 => 0,
                    2 => digits.parse::<i64>().ok()? * 3600,
                    4 => {
                        let n = digits.parse::<i64>().ok()?;
                        (n / 100) * 3600 + (n % 100) * 60
                    }
                    _ => return None,
                };
                extra_secs = if zone.starts_with('-') {
                    offset
                } else {
                    -offset
                };
            } else if words.first().is_some_and(|w| w.starts_with(['+', '-'])) {
                // GNU reads a sign after a time as a time zone.
                return None;
            }
        }
    }
    let mut i = 0usize;
    while i < words.len() {
        let word = words[i];
        i += 1;
        match word {
            "now" | "today" => continue,
            "yesterday" => {
                day.2 -= 1;
                continue;
            }
            "tomorrow" => {
                day.2 += 1;
                continue;
            }
            _ => {}
        }
        let digits_end = word
            .char_indices()
            .skip(1)
            .find(|(_, c)| !c.is_ascii_digit())
            .map_or(word.len(), |(at, _)| at);
        let (mut count, attached) = match word {
            "last" => (-1, ""),
            "next" => (1, ""),
            "+" | "-" => {
                let n = words.get(i)?.parse::<i64>().ok()?;
                i += 1;
                (if word == "-" { -n } else { n }, "")
            }
            _ => match word[..digits_end].parse::<i64>() {
                Ok(n) => (n, &word[digits_end..]),
                Err(_) => (1, word),
            },
        };
        let unit = if attached.is_empty() {
            i += 1;
            *words.get(i - 1)?
        } else {
            attached
        };
        if words.get(i) == Some(&"ago") {
            i += 1;
            count = -count;
        }
        match unit.strip_suffix('s').unwrap_or(unit) {
            "sec" | "second" => extra_secs += count,
            "min" | "minute" => extra_secs += count * 60,
            "hour" => extra_secs += count * 3600,
            "day" => day.2 += count,
            "week" => day.2 += count * 7,
            "fortnight" => day.2 += count * 14,
            "month" => day.1 += count,
            "year" => day.0 += count,
            _ => return None,
        }
    }
    Some(epoch_from_civil(utc, day, clock) + extra_secs)
}

/// `printf %q`: spells `arg` so that a shell reads it back unchanged.
pub(crate) fn quote_for_shell(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    if arg.chars().any(char::is_control) {
        let mut out = String::from("$'");
        for c in arg.chars() {
            match c {
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                '\x1b' => out.push_str("\\E"),
                '\'' | '\\' => out.extend(['\\', c]),
                c if c.is_control() => out.push_str(&format!("\\{:03o}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('\'');
        return out;
    }
    let mut out = String::new();
    for (i, c) in arg.chars().enumerate() {
        let special = " !\"$&'()*,;<>?[\\]^`{|}".contains(c) || i == 0 && matches!(c, '#' | '~');
        if special {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub(crate) fn run_date_sync(args: &[String]) -> (i32, String, String) {
    #[derive(Clone, Copy)]
    enum DateFmt {
        Default,
        IsoDate,
        IsoMinutes,
        IsoSeconds,
    }
    fn iso_mode(spec: &str) -> Option<DateFmt> {
        match spec {
            "" | "date" => Some(DateFmt::IsoDate),
            "minutes" => Some(DateFmt::IsoMinutes),
            "seconds" => Some(DateFmt::IsoSeconds),
            _ => None,
        }
    }
    let mut mode = DateFmt::Default;
    let mut utc = false;
    let mut custom_fmt: Option<String> = None;
    let mut date_text: Option<String> = None;
    let mut args = args.iter();
    while let Some(a) = args.next() {
        let attached = a
            .strip_prefix("--date=")
            .or_else(|| a.strip_prefix("-d").filter(|v| !v.is_empty()));
        if let Some(v) = attached {
            date_text = Some(v.to_string());
        } else if matches!(a.as_str(), "-d" | "--date" | "-ud") {
            utc |= a == "-ud";
            match args.next() {
                Some(v) => date_text = Some(v.clone()),
                None => {
                    let msg = format!("date: option '{a}' requires an argument\n");
                    return (1, String::new(), msg);
                }
            }
        } else if a == "-h" || a == "--help" {
            return (
                0,
                "usage: date [-u|--utc] [-d DATE] [-I[date|minutes|seconds]|--iso-8601[=SPEC]] [+FORMAT]\n"
                    .to_string(),
                String::new(),
            );
        } else if a == "-u" || a == "--utc" || a == "--universal" {
            utc = true;
        } else if let Some(spec) = a
            .strip_prefix("--iso-8601")
            .and_then(|r| if r.is_empty() { Some("") } else { r.strip_prefix('=') })
        {
            match iso_mode(spec) {
                Some(m) => mode = m,
                None => {
                    return (1, String::new(), format!("date: unsupported ISO-8601 precision '{spec}'\n"))
                }
            }
            custom_fmt = None;
        } else if let Some(f) = a.strip_prefix('+') {
            custom_fmt = Some(f.to_string());
        } else if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            let flags = &a[1..];
            if let Some(pos) = flags.find('I') {
                // `-I` consumes the rest of the cluster as its precision (`-Iseconds`, `-uI`).
                if !flags[..pos].chars().all(|c| c == 'u') {
                    let bad = flags[..pos].chars().find(|&c| c != 'u').unwrap_or('?');
                    return (1, String::new(), format!("date: unsupported flag '-{bad}'\n"));
                }
                if pos > 0 {
                    utc = true;
                }
                let spec = &flags[pos + 1..];
                match iso_mode(spec) {
                    Some(m) => mode = m,
                    None => {
                        return (1, String::new(), format!("date: unsupported ISO-8601 precision '{spec}'\n"))
                    }
                }
                custom_fmt = None;
            } else {
                for ch in flags.chars() {
                    match ch {
                        'u' => utc = true,
                        _ => return (1, String::new(), format!("date: unsupported flag '-{ch}'\n")),
                    }
                }
            }
        } else if a.starts_with('-') {
            return (1, String::new(), format!("date: unsupported flag '{a}'\n"));
        } else {
            return (1, String::new(), format!("date: unsupported operand '{a}'\n"));
        }
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let secs = match &date_text {
        None => secs,
        Some(text) => match parse_date_text(text, secs, utc) {
            Some(secs) => secs,
            None => return (1, String::new(), format!("date: invalid date '{text}'\n")),
        },
    };
    // `-u` ISO output keeps the historical `Z` suffix; local time uses `+HH:MM`.
    let iso_zone = if utc { "Z" } else { "%:z" };
    let fmt: Cow<'_, str> = match (&custom_fmt, mode) {
        (Some(f), _) => Cow::Borrowed(f.as_str()),
        (None, DateFmt::Default) => Cow::Borrowed(DATE_DEFAULT_FMT),
        (None, DateFmt::IsoDate) => Cow::Borrowed("%F"),
        (None, DateFmt::IsoMinutes) => Cow::Owned(format!("%FT%H:%M{iso_zone}")),
        (None, DateFmt::IsoSeconds) => Cow::Owned(format!("%FT%T{iso_zone}")),
    };
    match format_date_pattern(&fmt, secs, utc) {
        Ok(body) => (0, format!("{body}\n"), String::new()),
        Err(msg) => (1, String::new(), format!("{msg}\n")),
    }
}

fn env_or_proc(env: &HashMap<std::ffi::OsString, std::ffi::OsString>, key: &str) -> String {
    lookup_env_ci(env, key)
        .map(|v| v.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var(key).ok().filter(|s| !s.is_empty()))
        .unwrap_or_default()
}

pub(crate) fn run_hostname_sync(
    args: &[String],
    env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
) -> (i32, String, String) {
    for a in args {
        match a.as_str() {
            "-h" | "--help" => {
                return (
                    0,
                    "usage: hostname [-s|--short|-f|--fqdn]\n".to_string(),
                    String::new(),
                );
            }
            "-s" | "--short" | "-f" | "--fqdn" | "-F" => {}
            s if s.starts_with('-') => {
                return (1, String::new(), format!("hostname: unsupported flag '{s}'\n"));
            }
            other => {
                return (
                    1,
                    String::new(),
                    format!("hostname: unsupported operand '{other}'\n"),
                );
            }
        }
    }
    let name = env_or_proc(env, "COMPUTERNAME");
    let out = if name.is_empty() {
        "unknown".to_string()
    } else {
        name
    };
    (0, format!("{out}\n"), String::new())
}

pub(crate) fn run_whoami_sync(
    args: &[String],
    env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
) -> (i32, String, String) {
    if let Some(a) = args.first() {
        match a.as_str() {
            "-h" | "--help" => {
                return (0, "usage: whoami\n".to_string(), String::new());
            }
            s if s.starts_with('-') => {
                return (1, String::new(), format!("whoami: unsupported flag '{s}'\n"));
            }
            other => {
                return (
                    1,
                    String::new(),
                    format!("whoami: unsupported operand '{other}'\n"),
                );
            }
        }
    }
    let user = env_or_proc(env, "USERNAME");
    let domain = env_or_proc(env, "USERDOMAIN");
    let out = if user.is_empty() {
        "unknown\n".to_string()
    } else if domain.is_empty() {
        format!("{user}\n")
    } else {
        format!("{domain}\\{user}\n")
    };
    (0, out, String::new())
}

pub struct PrintenvCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for PrintenvCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let env_map = context.state.env_vars().clone();
        let mut stdout = context.stdout;
        let mut stderr = context.stderr;
        async move {
            let code = tokio::task::spawn_blocking(move || {
                run_printenv_sync(&args, &env_map, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

const PRINTENV_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("null", Some('0'), Some("null")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_printenv_sync(
    args: &[String],
    env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("printenv", PRINTENV_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            pipe_bytes(stdout, stderr, b"", format!("{e}\n").as_bytes());
            return 2;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "printenv",
            "[OPTION]... [VARIABLE]...",
            "Print the values of the specified environment VARIABLE(s), or all variables.",
            PRINTENV_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }
    let sep = if parsed.has("null") { '\0' } else { '\n' };
    let names = parsed.into_positionals();
    if names.is_empty() {
        let mut pairs: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned()))
            .collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = String::new();
        for (k, v) in pairs {
            out.push_str(&format!("{k}={v}{sep}"));
        }
        pipe_bytes(stdout, stderr, out.as_bytes(), b"");
        0
    } else {
        let mut code = 0;
        let mut out = String::new();
        for name in &names {
            match lookup_env_ci(env, name) {
                Some(v) => out.push_str(&format!("{}{sep}", v.to_string_lossy())),
                None => code = 1,
            }
        }
        pipe_bytes(stdout, stderr, out.as_bytes(), b"");
        code
    }
}

pub struct TimeCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for TimeCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env_map = context.state.env_vars().clone();
            let stdin_opt = if stdin_is_connected(&context.stdin) {
                Some(context.stdin)
            } else {
                None
            };
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_time_sync(&args, &cwd, &env_map, &ctx, stdin_opt, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

const TIME_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("posix", Some('p'), Some("portability")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_time_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse(
        "time",
        TIME_SPECS,
        args,
        ParseOptions {
            stop_at_first_positional: true,
            ..Default::default()
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            pipe_bytes(stdout, stderr, b"", format!("{e}\n").as_bytes());
            return 2;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "time",
            "[-p] [--] COMMAND [ARG]...",
            "Time a command and report elapsed wall-clock time on stderr.",
            TIME_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }
    let posix = parsed.has("posix");
    let rest = parsed.into_positionals();
    if rest.is_empty() {
        pipe_bytes(stdout, stderr, b"", b"time: missing command\n");
        return 2;
    }
    let start = Instant::now();
    let out = dispatch_nested_raw("time", &rest[0], &rest[1..], cwd, env, ctx, stdin);
    let elapsed = start.elapsed();
    let timing = if posix {
        format!("real {:.3}\nuser 0.000\nsys 0.000\n", elapsed.as_secs_f64())
    } else {
        format!("real\t{}ms\nuser\t0ms\nsys\t0ms\n", elapsed.as_millis())
    };
    // The timed command's stdout and stderr stay byte-exact; the report is appended to the
    // stderr bytes rather than being spliced into a lossily decoded string.
    let mut full_err = out.stderr;
    full_err.extend_from_slice(timing.as_bytes());
    pipe_bytes(stdout, stderr, &out.stdout, &full_err);
    out.exit_code
}

pub struct FoldCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for FoldCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_fold_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn wrap_fold_line(line: &str, width: usize, break_spaces: bool, by_bytes: bool, out: &mut String) {
    let mut rest = line;
    loop {
        let mut column = 0usize;
        let mut after_blank = None;
        let mut cut = None;
        for (idx, ch) in rest.char_indices() {
            column = match ch {
                _ if by_bytes => column + ch.len_utf8(),
                '\t' => (column / 8 + 1) * 8,
                '\u{8}' => column.saturating_sub(1),
                '\r' => 0,
                _ => column + 1,
            };
            if column > width && idx > 0 {
                cut = Some(after_blank.unwrap_or(idx));
                break;
            }
            if break_spaces && (ch == ' ' || ch == '\t') {
                after_blank = Some(idx + 1);
            }
        }
        let (piece, more) = rest.split_at(cut.unwrap_or(rest.len()));
        out.push_str(piece);
        out.push('\n');
        if cut.is_none() {
            return;
        }
        rest = more;
    }
}

pub(crate) const FOLD_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("spaces", Some('s'), Some("spaces")),
    FlagSpec::flag("bytes", Some('b'), Some("bytes")),
    FlagSpec::usize_range("width", Some('w'), Some("width"), 1, usize::MAX),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_fold_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("fold", FOLD_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 1;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "fold",
            "[OPTIONS] [FILE...]",
            "Wrap each input line to fit in specified width.",
            FOLD_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }
    let width = parsed.last_usize("width").unwrap_or(80);
    let break_spaces = parsed.has("spaces");
    let by_bytes = parsed.has("bytes");
    let files = parsed.into_positionals();

    let lines = match read_text_records(&files, cwd, ctx, &stdin, "fold", stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };
    let mut out = String::new();
    for (line, _, terminated) in lines {
        wrap_fold_line(line.trim_end_matches('\r'), width, break_spaces, by_bytes, &mut out);
        if !terminated {
            out.pop();
        }
    }
    pipe_bytes(stdout, stderr, out.as_bytes(), b"");
    0
}

pub struct CompactCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for CompactCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_compact_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(crate) const COMPACT_SPECS: &[FlagSpec] = &[FlagSpec::flag("help", Some('h'), Some("help"))];

pub(crate) fn run_compact_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("compact", COMPACT_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 1;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "compact",
            "[OPTIONS] [FILE...]",
            "Strip ANSI escapes and collapse repetitive log lines.",
            COMPACT_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }
    let files = parsed.into_positionals();
    let lines = match read_text_inputs(&files, cwd, ctx, &stdin, "compact", stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };
    let clean = output::strip_ansi(&lines.join("\n"));
    let folded = output::fold_compact(&clean);
    pipe_bytes(stdout, stderr, folded.as_bytes(), b"");
    if !folded.is_empty() && !folded.ends_with('\n') {
        let _ = stdout.write_all(b"\n");
    }
    0
}

// ============================================================================
// Mini-`awk` (field extraction, regex patterns, associative aggregation)
// ============================================================================

pub struct AwkCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for AwkCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_awk_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

const MAX_EVAL_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq)]
enum AwkTok {
    Ident(String),
    Str(String),
    Regex(String),
    Num(f64),
    Sym(String),
    Newline,
}

#[derive(Clone, Debug)]
enum AwkPat {
    Always,
    Begin,
    End,
    Regex(grep_regex::RegexMatcher),
    Expr(AwkExpr),
    Range(AwkExpr, AwkExpr),
}

#[derive(Clone, Debug)]
struct AwkRule {
    pat: AwkPat,
    body: Vec<AwkStmt>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AwkUnaryOp {
    Neg,
    Pos,
    Not,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AwkBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    Concat,
    Lt,
    Le,
    Eq,
    Ne,
    Ge,
    Gt,
    Match,
    NotMatch,
    And,
    Or,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AwkAssignOp {
    Assign,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
}

#[derive(Clone, Debug)]
enum AwkLValue {
    Var(String),
    Field(Box<AwkExpr>),
    ArrElem { arr: String, keys: Vec<AwkExpr> },
}

#[derive(Clone, Debug)]
enum AwkExpr {
    Num(f64),
    Str(String),
    Regex(String),
    Var(String),
    Field(Box<AwkExpr>),
    Index {
        arr: String,
        keys: Vec<AwkExpr>,
    },
    In {
        keys: Vec<AwkExpr>,
        arr: String,
    },
    Unary {
        op: AwkUnaryOp,
        expr: Box<AwkExpr>,
    },
    PreInc {
        target: AwkLValue,
        delta: f64,
    },
    PostInc {
        target: AwkLValue,
        delta: f64,
    },
    BinOp {
        op: AwkBinOp,
        lhs: Box<AwkExpr>,
        rhs: Box<AwkExpr>,
    },
    Ternary {
        cond: Box<AwkExpr>,
        then_e: Box<AwkExpr>,
        else_e: Box<AwkExpr>,
    },
    Assign {
        target: AwkLValue,
        op: AwkAssignOp,
        rhs: Box<AwkExpr>,
    },
    Call {
        name: String,
        args: Vec<AwkExpr>,
    },
    /// `getline`, `getline var`, `getline < file`, `getline var < file`.
    /// `file: None` reads the next record of the main input.
    /// Boxed to keep `AwkExpr` compact on tight (512 KiB / ARM64) stacks.
    Getline(Box<AwkGetlineExpr>),
}

#[derive(Clone, Debug)]
struct AwkGetlineExpr {
    target: Option<AwkLValue>,
    file: Option<AwkExpr>,
}

/// Output redirection of one `print` / `printf` statement: `> target` or `>> target`.
#[derive(Clone, Debug)]
struct AwkRedirect {
    append: bool,
    target: AwkExpr,
}

#[derive(Clone, Debug)]
enum AwkStmt {
    Print(Vec<AwkExpr>, Option<Box<AwkRedirect>>),
    Printf(Vec<AwkExpr>, Option<Box<AwkRedirect>>),
    Delete {
        arr: String,
        keys: Option<Vec<AwkExpr>>,
    },
    If {
        cond: AwkExpr,
        then_b: Vec<AwkStmt>,
        else_b: Vec<AwkStmt>,
    },
    ForIn {
        var: String,
        arr: String,
        body: Vec<AwkStmt>,
    },
    ForC {
        init: Option<Box<AwkStmt>>,
        cond: Option<AwkExpr>,
        step: Option<Box<AwkStmt>>,
        body: Vec<AwkStmt>,
    },
    While { cond: AwkExpr, body: Vec<AwkStmt> },
    Break,
    Continue,
    Next,
    Exit(Option<AwkExpr>),
    ExprStmt(AwkExpr),
    Noop,
}

impl Drop for AwkExpr {
    fn drop(&mut self) {
        fn drain_lvalue(lv: &mut AwkLValue, stack: &mut Vec<AwkExpr>) {
            match lv {
                AwkLValue::Var(_) => {}
                AwkLValue::Field(inner) => {
                    stack.push(std::mem::replace(inner.as_mut(), AwkExpr::Num(0.0)));
                }
                AwkLValue::ArrElem { keys, .. } => {
                    stack.extend(std::mem::take(keys));
                }
            }
        }
        fn drain_expr(expr: &mut AwkExpr, stack: &mut Vec<AwkExpr>) {
            match expr {
                AwkExpr::Num(_) | AwkExpr::Str(_) | AwkExpr::Regex(_) | AwkExpr::Var(_) => {}
                AwkExpr::Field(inner) | AwkExpr::Unary { expr: inner, .. } => {
                    stack.push(std::mem::replace(inner.as_mut(), AwkExpr::Num(0.0)));
                }
                AwkExpr::Index { keys, .. } | AwkExpr::In { keys, .. } => {
                    stack.extend(std::mem::take(keys));
                }
                AwkExpr::PreInc { target, .. } | AwkExpr::PostInc { target, .. } => {
                    drain_lvalue(target, stack);
                }
                AwkExpr::BinOp { lhs, rhs, .. } => {
                    stack.push(std::mem::replace(lhs.as_mut(), AwkExpr::Num(0.0)));
                    stack.push(std::mem::replace(rhs.as_mut(), AwkExpr::Num(0.0)));
                }
                AwkExpr::Ternary { cond, then_e, else_e } => {
                    stack.push(std::mem::replace(cond.as_mut(), AwkExpr::Num(0.0)));
                    stack.push(std::mem::replace(then_e.as_mut(), AwkExpr::Num(0.0)));
                    stack.push(std::mem::replace(else_e.as_mut(), AwkExpr::Num(0.0)));
                }
                AwkExpr::Assign { target, rhs, .. } => {
                    drain_lvalue(target, stack);
                    stack.push(std::mem::replace(rhs.as_mut(), AwkExpr::Num(0.0)));
                }
                AwkExpr::Call { args, .. } => {
                    stack.extend(std::mem::take(args));
                }
                AwkExpr::Getline(gl) => {
                    if let Some(lv) = &mut gl.target {
                        drain_lvalue(lv, stack);
                    }
                    if let Some(f) = &mut gl.file {
                        stack.push(std::mem::replace(f, AwkExpr::Num(0.0)));
                    }
                }
            }
        }
        let mut stack = Vec::new();
        drain_expr(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            drain_expr(&mut node, &mut stack);
        }
    }
}

impl Drop for AwkStmt {
    fn drop(&mut self) {
        fn drain_stmt(stmt: &mut AwkStmt, stack: &mut Vec<AwkStmt>) {
            match stmt {
                AwkStmt::If { then_b, else_b, .. } => {
                    stack.extend(std::mem::take(then_b));
                    stack.extend(std::mem::take(else_b));
                }
                AwkStmt::ForIn { body, .. } | AwkStmt::While { body, .. } => {
                    stack.extend(std::mem::take(body));
                }
                AwkStmt::ForC { init, step, body, .. } => {
                    if let Some(s) = init.take() {
                        stack.push(*s);
                    }
                    if let Some(s) = step.take() {
                        stack.push(*s);
                    }
                    stack.extend(std::mem::take(body));
                }
                AwkStmt::Print(..)
                | AwkStmt::Printf(..)
                | AwkStmt::Delete { .. }
                | AwkStmt::Break
                | AwkStmt::Continue
                | AwkStmt::Next
                | AwkStmt::Exit(_)
                | AwkStmt::ExprStmt(_)
                | AwkStmt::Noop => {}
            }
        }
        let mut stack = Vec::new();
        drain_stmt(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            drain_stmt(&mut node, &mut stack);
        }
    }
}

#[derive(Clone, Debug, Default)]
enum AwkVal {
    #[default]
    Uninit,
    Num(f64),
    Str(String),
    NumStr(String, f64),
}

impl AwkVal {
    fn from_input(s: String) -> Self {
        if let Some(n) = parse_strict_awk_num(&s) {
            AwkVal::NumStr(s, n)
        } else {
            AwkVal::Str(s)
        }
    }

    fn as_num(&self) -> f64 {
        match self {
            AwkVal::Uninit => 0.0,
            AwkVal::Num(n) | AwkVal::NumStr(_, n) => *n,
            AwkVal::Str(s) => parse_awk_num_prefix(s),
        }
    }

    fn to_awk_str(&self) -> Cow<'_, str> {
        match self {
            AwkVal::Uninit => Cow::Borrowed(""),
            AwkVal::Num(n) => Cow::Owned(fmt_awk_num(*n)),
            AwkVal::Str(s) | AwkVal::NumStr(s, _) => Cow::Borrowed(s.as_str()),
        }
    }

    fn is_truthy(&self) -> bool {
        match self {
            AwkVal::Uninit => false,
            AwkVal::Num(n) | AwkVal::NumStr(_, n) => *n != 0.0 && !n.is_nan(),
            AwkVal::Str(s) => !s.is_empty(),
        }
    }

    fn is_numeric_for_cmp(&self) -> bool {
        matches!(self, AwkVal::Num(_) | AwkVal::NumStr(_, _))
    }
}

fn norm_zero(n: f64) -> f64 {
    if n == 0.0 { 0.0 } else { n }
}

fn parse_awk_num_span(s: &str) -> Option<(f64, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    let mut has_digits = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        has_digits = true;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_digits = true;
            i += 1;
        }
    }
    if !has_digits {
        return None;
    }
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        let exp_start = i;
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let mut exp_digits = false;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            exp_digits = true;
            i += 1;
        }
        if !exp_digits {
            i = exp_start;
        }
    }
    let f = s[start..i].parse::<f64>().ok()?;
    if f.is_finite() {
        Some((norm_zero(f), i))
    } else {
        None
    }
}

fn parse_strict_awk_num(s: &str) -> Option<f64> {
    let (n, end) = parse_awk_num_span(s)?;
    if s[end..].trim().is_empty() {
        Some(n)
    } else {
        None
    }
}

fn parse_awk_num_prefix(s: &str) -> f64 {
    parse_awk_num_span(s).map(|(n, _)| n).unwrap_or(0.0)
}

fn awk_cmp(a: &AwkVal, b: &AwkVal) -> std::cmp::Ordering {
    match (a, b) {
        (AwkVal::Uninit, AwkVal::Uninit) => std::cmp::Ordering::Equal,
        (AwkVal::Uninit, AwkVal::Num(n)) | (AwkVal::Uninit, AwkVal::NumStr(_, n)) => {
            0.0f64.total_cmp(&norm_zero(*n))
        }
        (AwkVal::Num(n), AwkVal::Uninit) | (AwkVal::NumStr(_, n), AwkVal::Uninit) => {
            norm_zero(*n).total_cmp(&0.0)
        }
        (AwkVal::Uninit, AwkVal::Str(s)) => "".cmp(s.as_str()),
        (AwkVal::Str(s), AwkVal::Uninit) => s.as_str().cmp(""),
        _ if a.is_numeric_for_cmp() && b.is_numeric_for_cmp() => {
            norm_zero(a.as_num()).total_cmp(&norm_zero(b.as_num()))
        }
        _ => a.to_awk_str().cmp(&b.to_awk_str()),
    }
}

fn unescape_awk_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('a') => out.push('\x07'),
            Some('b') => out.push('\x08'),
            Some('f') => out.push('\x0c'),
            Some('v') => out.push('\x0b'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('/') => out.push('/'),
            Some(d @ '0'..='7') => {
                let val = decode_octal_byte(d, &mut chars, false);
                push_byte_escape_run(&mut out, val, &mut chars, false);
            }
            Some('x') => {
                if let Some(v) = decode_printf_hex(&mut chars, 2) {
                    push_byte_escape_run(&mut out, v, &mut chars, false);
                } else {
                    out.push('x');
                }
            }
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

const MAX_AWK_REGEX_CACHE: usize = 256;
/// Upper bound for `$N = v` / `NF = n`: one assignment must not allocate an
/// unbounded field vector (`$2000000000 = 1` would otherwise OOM).
const MAX_AWK_FIELD_IDX: usize = 1_000_000;
const AWK_TOO_MUCH_MEMORY: &str = "awk: this program needs too much memory";

/// Upper bound on simultaneously open `getline < file` readers and on open `print > file`
/// writers; a program that never calls `close()` fails cleanly instead of exhausting handles.
const MAX_AWK_OPEN_STREAMS: usize = 256;
/// Redirected output is buffered per file and written to disk in chunks of this size.
const AWK_OUT_BUF_BYTES: usize = 64 * 1024;

/// A failure that ends the whole `awk` run with a specific exit code.
#[derive(Debug)]
struct AwkFatal {
    msg: String,
    code: i32,
}

/// Decoded text of one input plus the offset of the next unread record. The main input and
/// every `getline < file` reader are one of these, so a record is consumed exactly once no
/// matter which construct asks for it.
struct AwkTextCursor {
    text: String,
    pos: usize,
    /// The rest of a pipe, read when the text runs out.
    more: Option<AwkStream>,
}

/// A pipe whose text is not all there yet.
struct AwkStream {
    pipe: ShellPipeReader,
    ctx: ExecCtx,
    decoder: StreamDecoder,
    /// How much of the unread text is known to hold no `rs`.
    searched: usize,
    rs: char,
}

impl AwkStream {
    fn new(pipe: ShellPipeReader, ctx: ExecCtx) -> Self {
        Self {
            pipe,
            decoder: StreamDecoder::new(ctx.fallback_preference()),
            ctx,
            searched: 0,
            rs: '\n',
        }
    }

    /// Waits for more and adds it to `text`. `Ok(false)` once the pipe has ended.
    fn read_on(&mut self, text: &mut String) -> std::io::Result<bool> {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = match self.pipe.read(&mut chunk) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                n => n?,
            };
            if self.ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("stopped before the end of the input"));
            }
            if text.len() > MAX_STDIN {
                return Err(std::io::Error::other("a record of more than 4 GiB"));
            }
            let invalid = self.decoder.push(&chunk[..n], n == 0, text);
            self.ctx.record_lossy_replacements(invalid);
            return Ok(n > 0);
        }
    }
}

impl AwkTextCursor {
    fn new(text: String) -> Self {
        Self {
            text,
            pos: 0,
            more: None,
        }
    }

    fn from_pipe(pipe: ShellPipeReader, ctx: ExecCtx) -> Self {
        Self {
            more: Some(AwkStream::new(pipe, ctx)),
            ..Self::new(String::new())
        }
    }

    fn has_record(&self) -> bool {
        self.pos < self.text.len()
    }

    /// Whether the next record is only complete once more of the pipe has been read.
    fn must_wait(&mut self, rs: char) -> bool {
        let Some(more) = &mut self.more else {
            return false;
        };
        if more.rs != rs {
            more.rs = rs;
            more.searched = 0;
        }
        let unread = &self.text[self.pos..];
        if unread[more.searched..].contains(rs) {
            // Searched again from the start of the record that follows.
            more.searched = 0;
            return false;
        }
        more.searched = unread.len();
        true
    }

    fn wait(&mut self) -> std::io::Result<()> {
        if let Some(more) = &mut self.more {
            // What has been used is not needed any more, however long the pipe goes on.
            self.text.drain(..self.pos);
            self.pos = 0;
            if !more.read_on(&mut self.text)? {
                self.more = None;
            }
        }
        Ok(())
    }

    /// Next record without its separator. CRLF input reads as LF, as in gawk's text mode.
    fn next_record(&mut self, rs: char) -> Option<Cow<'_, str>> {
        if !self.has_record() {
            return None;
        }
        let rest = &self.text[self.pos..];
        let end = if rs == '\n' {
            memchr::memchr(b'\n', rest.as_bytes())
        } else {
            rest.find(rs)
        };
        let (record, advance) = match end {
            Some(end) => (&rest[..end], end + rs.len_utf8()),
            None => (rest, rest.len()),
        };
        self.pos += advance;
        Some(if rs == '\n' {
            Cow::Borrowed(record.trim_end_matches('\r'))
        } else if record.contains('\r') {
            Cow::Owned(record.replace("\r\n", "\n"))
        } else {
            Cow::Borrowed(record)
        })
    }
}

fn is_awk_input(name: &str) -> bool {
    matches!(name, "-" | "/dev/stdin")
}

/// Result of one `getline` read.
enum AwkGetline {
    Record(String),
    Eof,
    Error,
}

/// A file opened by `print > file` / `print >> file`. Bytes are buffered and the workspace
/// cache is invalidated whenever the file on disk actually changes: on open, on every chunk
/// written, and when the handle closes (which `Drop` guarantees on every exit path).
struct AwkOutFile {
    path: PathBuf,
    file: Option<File>,
    buf: Vec<u8>,
}

impl AwkOutFile {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.buf.extend_from_slice(bytes);
        if self.buf.len() >= AWK_OUT_BUF_BYTES {
            self.flush()
        } else {
            Ok(())
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let res = match self.file.as_mut() {
            Some(file) => file.write_all(&self.buf).and_then(|()| file.flush()),
            None => Ok(()),
        };
        self.buf.clear();
        workspace_cache::global().invalidate_file_mutation(&self.path, false);
        res
    }
}

impl Drop for AwkOutFile {
    fn drop(&mut self) {
        let _ = self.flush();
        // Close the handle before the final invalidation so size and mtime are settled.
        self.file = None;
        workspace_cache::global().invalidate_file_mutation(&self.path, false);
    }
}

/// Where one redirect target name sends its output.
enum AwkOutSink {
    /// `/dev/null`: discarded.
    Null,
    /// `/dev/stdout`: appended to the program's normal output, in order.
    Stdout,
    /// `/dev/stderr`: collected and written to stderr on every exit path.
    Stderr,
    File(AwkOutFile),
}

/// Everything `awk` needs to read input and write redirected output.
#[derive(Default)]
struct AwkIo {
    ctx: Option<ExecCtx>,
    cwd: PathBuf,
    stdin: Option<ShellPipeReader>,
    /// Where `AwkVm::out` and `AwkVm::err_out` go while the program still runs.
    stdout: Option<ShellPipeWriter>,
    stderr: Option<ShellPipeWriter>,
    /// Main-input operands not opened yet (`-` is stdin).
    main_files: VecDeque<String>,
    /// Main-input file currently being read; shared by the rule loop and `getline`.
    main_cur: Option<AwkTextCursor>,
    /// Whether the main input is `input` instead.
    main_is_input: bool,
    /// The command's own input, once opened. Whoever asks for it gets its next record.
    input: Option<AwkTextCursor>,
    /// Whether a `getline` named it since the last `close`.
    input_named: bool,
    /// Main-input failure seen by a `getline` (which only returns -1); the rule loop or the
    /// end of the run reports it with its original exit code.
    main_err: Option<AwkFatal>,
    /// `getline < file` readers keyed by the file name as written in the program.
    readers: HashMap<String, AwkTextCursor>,
    /// `print > file` writers keyed by the file name as written in the program.
    writers: HashMap<String, AwkOutSink>,
}

struct AwkVm {
    vars: HashMap<String, AwkVal>,
    arrays: HashMap<String, HashMap<String, AwkVal>>,
    pinned: u8,
    fields: Vec<AwkVal>,
    field_count: usize,
    nr: usize,
    fnr: usize,
    fs: String,
    ofs: String,
    ors: String,
    rs: char,
    exit_status: i32,
    subsep: String,
    out: String,
    /// Text sent to `/dev/stderr` by redirected `print` / `printf`, plus stream warnings.
    err_out: String,
    next_flag: bool,
    break_flag: bool,
    continue_flag: bool,
    exit_code: Option<i32>,
    regex_cache: HashMap<String, Result<Arc<grep_regex::RegexMatcher>, String>>,
    stats: Option<Arc<ExecStats>>,
    memory: crate::memory::MemoryWatch,
    io: AwkIo,
}

impl Default for AwkVm {
    fn default() -> Self {
        Self {
            vars: HashMap::new(),
            arrays: HashMap::new(),
            pinned: 0,
            fields: Vec::new(),
            field_count: 0,
            nr: 0,
            fnr: 0,
            fs: " ".to_string(),
            ofs: " ".to_string(),
            ors: "\n".to_string(),
            rs: '\n',
            exit_status: 0,
            subsep: "\x1c".to_string(),
            out: String::new(),
            err_out: String::new(),
            next_flag: false,
            break_flag: false,
            continue_flag: false,
            exit_code: None,
            regex_cache: HashMap::new(),
            stats: None,
            memory: Default::default(),
            io: AwkIo::default(),
        }
    }
}

impl AwkVm {
    fn aborted(&self) -> bool {
        self.stats
            .as_ref()
            .is_some_and(|s| s.abort_flag.load(Ordering::Relaxed))
    }

    /// Where the main input is read from.
    fn main_cursor(&mut self) -> &mut Option<AwkTextCursor> {
        if self.io.main_is_input {
            &mut self.io.input
        } else {
            &mut self.io.main_cur
        }
    }

    /// Opens the command's own input unless that has been done.
    fn open_own_input(&mut self) -> Result<(), AwkFatal> {
        if self.io.input.is_none() {
            self.io.input = Some(self.open_input("-")?);
        }
        Ok(())
    }

    /// Opens one input (`-` is the command's stdin, taken only once). A pipe is read as its
    /// records are needed, anything else at once. File operands go through the `--root` read
    /// fence.
    fn open_input(&mut self, name: &str) -> Result<AwkTextCursor, AwkFatal> {
        let Some(ctx) = self.io.ctx.as_ref() else {
            return Err(AwkFatal {
                msg: format!("awk: {name}: input is unavailable"),
                code: 2,
            });
        };
        let bytes: Arc<Vec<u8>> = if name == "-" {
            let raw = match self.io.stdin.take() {
                Some(pipe @ ShellPipeReader::OsPipe(_)) => {
                    return Ok(AwkTextCursor::from_pipe(pipe, ctx.clone()));
                }
                Some(stdin) => read_stdin(&stdin, ctx, 0).map_err(|e| AwkFatal {
                    msg: format!("awk: {name}: {e}"),
                    code: 2,
                })?,
                None => Vec::new(),
            };
            Arc::new(raw)
        } else if crate::shell::fence::is_null_device(name) {
            Arc::new(Vec::new())
        } else {
            let full = ctx
                .resolve_path(&self.io.cwd, name, PathAccess::Read)
                .map_err(|msg| AwkFatal { msg, code: 1 })?;
            workspace_cache::global()
                .read_file_verified(&full)
                .map_err(|e| AwkFatal {
                    msg: format!("awk: {name}: {e}"),
                    code: 2,
                })?
        };
        let dec = crate::encoding::decode_bytes_smart(&bytes, ctx.fallback_preference(), true);
        ctx.record_lossy_replacements(dec.invalid_sequences);
        Ok(AwkTextCursor::new(dec.text))
    }

    /// Reads on in a pipe until `cursor` has its next record or the pipe ends. What the program
    /// has printed goes out first, because the wait may be long.
    fn fill(&mut self, cursor: &mut AwkTextCursor) -> Result<(), AwkFatal> {
        while cursor.must_wait(self.rs) {
            self.flush_out();
            cursor.wait().map_err(|e| AwkFatal {
                msg: format!("awk: -: {e}"),
                code: 2,
            })?;
        }
        Ok(())
    }

    fn flush_out(&mut self) {
        // The real `awk` keeps back only its normal output.
        if let (Some(stderr), false) = (&mut self.io.stderr, self.err_out.is_empty()) {
            let _ = stderr.write_all(self.err_out.as_bytes());
            self.err_out.clear();
        }
        if let (Some(stdout), false) = (&mut self.io.stdout, self.out.is_empty()) {
            let _ = stdout.write_all(self.out.as_bytes());
            self.out.clear();
        }
    }

    fn is_directory(&self, name: &str) -> bool {
        self.io.ctx.as_ref().is_some_and(|ctx| {
            ctx.resolve_path(&self.io.cwd, name, PathAccess::Read)
                .is_ok_and(|path| path.is_dir())
        })
    }

    /// Makes sure the main-input cursor points at an unread record, opening the next operand
    /// (and restarting `FNR`) as needed. `Ok(false)` means the main input is exhausted.
    fn ensure_main_record(&mut self) -> Result<bool, AwkFatal> {
        if let Some(pending) = self.io.main_err.take() {
            return Err(pending);
        }
        loop {
            if let Some(mut cursor) = self.main_cursor().take() {
                self.fill(&mut cursor)?;
                let has_record = cursor.has_record();
                *self.main_cursor() = Some(cursor);
                if has_record {
                    return Ok(true);
                }
            }
            self.io.main_cur = None;
            self.io.main_is_input = false;
            let Some(name) = self.io.main_files.pop_front() else {
                return Ok(false);
            };
            if self.is_directory(&name) {
                self.err_out.push_str(&format!(
                    "awk: warning: command line argument `{name}' is a directory: skipped\n"
                ));
                continue;
            }
            if is_awk_input(&name) {
                self.open_own_input()?;
                self.io.main_is_input = true;
            } else {
                self.io.main_cur = Some(self.open_input(&name)?);
            }
            self.vars
                .insert("FILENAME".to_string(), AwkVal::Str(name.clone()));
            self.fnr = 0;
            self.pinned &= !awk_pin("FNR");
        }
    }

    fn bump_record_counters(&mut self) {
        self.nr = self.nr.saturating_add(1);
        self.fnr = self.fnr.saturating_add(1);
        self.pinned &= !(awk_pin("NR") | awk_pin("FNR"));
    }

    /// Advances the main input by one record and loads it into `$0`/`NF`, updating `NR` and
    /// `FNR`. Used by the rule loop and by bare `getline`. `Ok(false)` at end of input.
    fn next_main_record(&mut self) -> Result<bool, AwkFatal> {
        if !self.ensure_main_record()? {
            return Ok(false);
        }
        let Some(mut cur) = self.main_cursor().take() else {
            return Ok(false);
        };
        if let Some(line) = cur.next_record(self.rs) {
            self.bump_record_counters();
            self.split_fields(&line);
        }
        *self.main_cursor() = Some(cur);
        Ok(true)
    }

    /// Advances the main input by one record for `getline var`: `NR`/`FNR` move, `$0` and
    /// `NF` are left alone.
    fn next_main_record_text(&mut self) -> Result<Option<String>, AwkFatal> {
        if !self.ensure_main_record()? {
            return Ok(None);
        }
        let rs = self.rs;
        let line = self
            .main_cursor()
            .as_mut()
            .and_then(|c| c.next_record(rs))
            .map(Cow::into_owned);
        if line.is_some() {
            self.bump_record_counters();
        }
        Ok(line)
    }

    /// One record for `getline [var] < file`. Each file name keeps its own reader until
    /// `close(name)`. An unreadable or fenced-off file is `AwkGetline::Error` (-1), as in awk.
    fn next_file_record(&mut self, name: &str) -> Result<AwkGetline, String> {
        if name.is_empty() {
            return Ok(AwkGetline::Error);
        }
        let is_input = is_awk_input(name);
        if is_input {
            self.io.input_named = true;
            if let Err(fatal) = self.open_own_input() {
                self.err_out.push_str(&format!("{}\n", fatal.msg));
                return Ok(AwkGetline::Error);
            }
        } else if !self.io.readers.contains_key(name) {
            if self.io.readers.len() >= MAX_AWK_OPEN_STREAMS {
                return Err(format!(
                    "awk: too many open getline files (max {MAX_AWK_OPEN_STREAMS}); close(file) the ones no longer needed"
                ));
            }
            match self.open_input(name) {
                Ok(cursor) => {
                    self.io.readers.insert(name.to_string(), cursor);
                }
                Err(fatal) => {
                    // A `--root` refusal (code 1) is worth one visible line; a merely missing
                    // file stays silent because scripts probe for those on purpose.
                    if fatal.code == 1 && self.err_out.len() < AWK_OUT_BUF_BYTES {
                        self.err_out.push_str(&fatal.msg);
                        self.err_out.push('\n');
                    }
                    return Ok(AwkGetline::Error);
                }
            }
        }
        let taken = if is_input {
            self.io.input.take().map(|cursor| (String::new(), cursor))
        } else {
            self.io.readers.remove_entry(name)
        };
        let Some((name, mut cursor)) = taken else {
            return Ok(AwkGetline::Eof);
        };
        let filled = self.fill(&mut cursor);
        let line = cursor.next_record(self.rs).map(Cow::into_owned);
        if is_input {
            self.io.input = Some(cursor);
        } else {
            self.io.readers.insert(name, cursor);
        }
        if let Err(fatal) = filled {
            self.err_out.push_str(&format!("{}\n", fatal.msg));
            return Ok(AwkGetline::Error);
        }
        Ok(line.map_or(AwkGetline::Eof, AwkGetline::Record))
    }

    #[inline(never)]
    fn eval_getline(
        &mut self,
        target: Option<&AwkLValue>,
        file: Option<&AwkExpr>,
        depth: usize,
    ) -> Result<AwkVal, String> {
        let got = match (file, target) {
            (Some(file_expr), _) => {
                let name_val = self.eval_expr(file_expr, depth + 1)?;
                let name = name_val.to_awk_str().into_owned();
                self.next_file_record(&name)?
            }
            (None, None) => {
                // Bare `getline`: the shared cursor refills `$0`/`NF`/`NR`/`FNR` in place.
                let status = match self.next_main_record() {
                    Ok(true) => 1.0,
                    Ok(false) => 0.0,
                    Err(fatal) => {
                        self.io.main_err = Some(fatal);
                        -1.0
                    }
                };
                return Ok(AwkVal::Num(status));
            }
            (None, Some(_)) => match self.next_main_record_text() {
                Ok(Some(line)) => AwkGetline::Record(line),
                Ok(None) => AwkGetline::Eof,
                Err(fatal) => {
                    self.io.main_err = Some(fatal);
                    AwkGetline::Error
                }
            },
        };
        let status = match got {
            AwkGetline::Record(line) => {
                match target {
                    Some(lv) => {
                        let (_, key_opt, idx_opt) = self.eval_lvalue_get(lv, depth + 1)?;
                        self.eval_lvalue_set(lv, key_opt, idx_opt, AwkVal::from_input(line))?;
                    }
                    None => self.split_fields(&line),
                }
                1.0
            }
            AwkGetline::Eof => 0.0,
            AwkGetline::Error => -1.0,
        };
        Ok(AwkVal::Num(status))
    }

    /// Resolves and opens one redirect target. Every name goes through the shared safe-write
    /// resolver, which applies the `--root` fence and refuses directories, NTFS alternate
    /// data streams and reserved device names.
    fn open_out_sink(&self, name: &str, append: bool) -> Result<AwkOutSink, String> {
        let Some(ctx) = self.io.ctx.as_ref() else {
            return Err("awk: output redirection is unavailable".into());
        };
        if name.is_empty() {
            return Err("awk: output redirection target is an empty string".into());
        }
        let target = resolve_safe_write_target(
            name,
            &self.io.cwd,
            ctx.root.as_deref(),
            DirTargetPolicy::Error,
            NullDevicePolicy::AllowSink,
        )
        .map_err(|msg| write_target_err("awk", &msg))?;
        Ok(match target {
            ResolvedWriteTarget::NullSink => AwkOutSink::Null,
            ResolvedWriteTarget::Stdout => AwkOutSink::Stdout,
            ResolvedWriteTarget::Stderr => AwkOutSink::Stderr,
            ResolvedWriteTarget::File(path) => {
                let mut opts = OpenOptions::new();
                if append {
                    opts.create(true).append(true);
                } else {
                    opts.create(true).write(true).truncate(true);
                }
                let file = opts.open(&path).map_err(|e| format!("awk: {name}: {e}"))?;
                workspace_cache::global().invalidate_file_mutation(&path, true);
                AwkOutSink::File(AwkOutFile {
                    path,
                    file: Some(file),
                    buf: Vec::new(),
                })
            }
        })
    }

    /// Sends `text` to the redirect target `name`. The target is opened on first use (`>`
    /// truncates then, `>>` appends) and stays open, so later writes to the same name append
    /// to it until `close(name)`.
    #[inline(never)]
    fn write_redirect(&mut self, name: &str, append: bool, text: &str) -> Result<(), String> {
        if !self.io.writers.contains_key(name) {
            if self.io.writers.len() >= MAX_AWK_OPEN_STREAMS {
                return Err(format!(
                    "awk: too many open output files (max {MAX_AWK_OPEN_STREAMS}); close(file) the ones no longer needed"
                ));
            }
            let sink = self.open_out_sink(name, append)?;
            self.io.writers.insert(name.to_string(), sink);
        }
        match self.io.writers.get_mut(name) {
            Some(AwkOutSink::Stdout) => self.out.push_str(text),
            Some(AwkOutSink::Stderr) => self.err_out.push_str(text),
            Some(AwkOutSink::File(f)) => f
                .write(text.as_bytes())
                .map_err(|e| format!("awk: {name}: {e}"))?,
            Some(AwkOutSink::Null) | None => {}
        }
        Ok(())
    }

    /// `close(name)`: flushes and drops the writer and/or reader opened under `name`.
    /// Returns 0, or -1 when nothing was open under that name or the final write failed.
    fn close_stream(&mut self, name: &str) -> i32 {
        let writer = self.io.writers.remove(name);
        // What is left of the command's own input can still be asked for.
        let was_read = self.io.readers.remove(name).is_some()
            || is_awk_input(name) && std::mem::take(&mut self.io.input_named);
        if writer.is_none() && !was_read {
            return -1;
        }
        if let Some(AwkOutSink::File(mut f)) = writer {
            if let Err(e) = f.flush() {
                self.err_out.push_str(&format!("awk: {name}: {e}\n"));
                return -1;
            }
        }
        0
    }

    /// `fflush()` / `fflush(name)`: writes buffered redirect output to disk.
    fn flush_streams(&mut self, name: Option<&str>) -> i32 {
        let mut status = 0;
        match name {
            Some(n) => match self.io.writers.get_mut(n) {
                Some(AwkOutSink::File(f)) => {
                    if f.flush().is_err() {
                        status = -1;
                    }
                }
                Some(_) => {}
                None => status = -1,
            },
            None => {
                for sink in self.io.writers.values_mut() {
                    if let AwkOutSink::File(f) = sink {
                        if f.flush().is_err() {
                            status = -1;
                        }
                    }
                }
            }
        }
        status
    }

    /// Flushes and closes every redirect writer and drops every `getline` reader. Runs on
    /// every way out of the program, including error exits. Returns the first write error.
    fn close_all_streams(&mut self) -> Option<String> {
        let mut first_err = None;
        for (name, sink) in self.io.writers.drain() {
            if let AwkOutSink::File(mut f) = sink {
                if let Err(e) = f.flush() {
                    first_err.get_or_insert_with(|| format!("awk: {name}: {e}"));
                }
            }
        }
        self.io.readers.clear();
        self.io.main_cur = None;
        self.io.input = None;
        first_err
    }

    fn render_print(&mut self, exprs: &[AwkExpr]) -> Result<String, String> {
        let mut line = if exprs.is_empty() {
            self.field_str(0).into_owned()
        } else {
            let mut vals = Vec::with_capacity(exprs.len());
            for e in exprs {
                vals.push(self.eval_expr(e, 0)?.to_awk_str().into_owned());
            }
            vals.join(&self.ofs)
        };
        line.push_str(&self.ors);
        Ok(line)
    }

    fn render_printf(&mut self, exprs: &[AwkExpr]) -> Result<String, String> {
        let Some(fmt_expr) = exprs.first() else {
            return Ok(String::new());
        };
        let fmt = self.eval_expr(fmt_expr, 0)?.to_awk_str().into_owned();
        let mut vals = Vec::with_capacity(exprs.len().saturating_sub(1));
        for e in &exprs[1..] {
            vals.push(self.eval_expr(e, 0)?);
        }
        awk_format(&fmt, &vals)
    }

    /// `print`/`printf` with or without a redirect: the text is rendered first, then the
    /// redirect target (if any) is evaluated, as in awk.
    #[inline(never)]
    fn exec_output(
        &mut self,
        exprs: &[AwkExpr],
        redirect: Option<&AwkRedirect>,
        is_printf: bool,
    ) -> Result<(), String> {
        let text = if is_printf {
            self.render_printf(exprs)?
        } else {
            self.render_print(exprs)?
        };
        match redirect {
            None => {
                self.out.push_str(&text);
                Ok(())
            }
            Some(rd) => {
                let name = self.eval_expr(&rd.target, 0)?.to_awk_str().into_owned();
                self.write_redirect(&name, rd.append, &text)
            }
        }
    }

    fn get_or_compile_regex(&mut self, pat: &str) -> Result<Arc<grep_regex::RegexMatcher>, String> {
        if let Some(cached) = self.regex_cache.get(pat) {
            return cached.clone();
        }
        let compiled = RegexMatcherBuilder::new()
            .dot_matches_new_line(true)
            .build(pat)
            .map(Arc::new)
            .map_err(|e| format!("awk: invalid regex /{pat}/: {e}"));
        if self.regex_cache.len() >= MAX_AWK_REGEX_CACHE {
            self.regex_cache.clear();
        }
        self.regex_cache.insert(pat.to_string(), compiled.clone());
        compiled
    }

    fn write_field_slot(fields: &mut Vec<AwkVal>, cursor: &mut usize, part: &str) {
        let idx = *cursor;
        *cursor += 1;
        if idx >= fields.len() {
            fields.push(AwkVal::from_input(part.to_string()));
            return;
        }
        let old = std::mem::replace(&mut fields[idx], AwkVal::Uninit);
        let buf = match old {
            AwkVal::Str(mut s) | AwkVal::NumStr(mut s, _) => {
                s.clear();
                s.push_str(part);
                s
            }
            AwkVal::Uninit | AwkVal::Num(_) => part.to_string(),
        };
        fields[idx] = AwkVal::from_input(buf);
    }

    fn split_fields(&mut self, line: &str) {
        let mut cursor = 0usize;
        Self::write_field_slot(&mut self.fields, &mut cursor, line);
        if self.fs == " " {
            for part in line.split([' ', '\t', '\n']).filter(|p| !p.is_empty()) {
                Self::write_field_slot(&mut self.fields, &mut cursor, part);
            }
        } else if self.fs.chars().count() == 1 {
            if !line.is_empty() {
                let delim = self.fs.chars().next().unwrap();
                for part in line.split(delim) {
                    Self::write_field_slot(&mut self.fields, &mut cursor, part);
                }
            }
        } else {
            let fs_pat = self.fs.clone();
            if let Ok(rm) = self.get_or_compile_regex(&fs_pat) {
                if !line.is_empty() {
                    let mut last = 0usize;
                    let _ = rm.find_iter(line.as_bytes(), |m| {
                        if m.end() <= m.start() || m.start() < last {
                            return true;
                        }
                        if let Some(seg) = line.get(last..m.start()) {
                            Self::write_field_slot(&mut self.fields, &mut cursor, seg);
                            last = m.end();
                            true
                        } else {
                            false
                        }
                    });
                    Self::write_field_slot(
                        &mut self.fields,
                        &mut cursor,
                        line.get(last..).unwrap_or(""),
                    );
                }
            } else if !line.is_empty() {
                for part in line.split(&fs_pat) {
                    Self::write_field_slot(&mut self.fields, &mut cursor, part);
                }
            }
        }
        self.field_count = cursor;
        if self.fields.len() > 4096 && cursor < 128 {
            self.fields.truncate(128);
            self.fields.shrink_to(128);
        }
        self.pinned &= !awk_pin("NF");
    }

    /// A field past `NF` is the empty string: unlike an unassigned variable it is not `== 0`.
    fn field_val(&self, idx: usize) -> AwkVal {
        if idx < self.field_count {
            self.fields[idx].clone()
        } else {
            AwkVal::Str(String::new())
        }
    }

    fn field_str(&self, idx: usize) -> Cow<'_, str> {
        if idx < self.field_count {
            self.fields[idx].to_awk_str()
        } else {
            Cow::Borrowed("")
        }
    }

    fn set_field(&mut self, idx: usize, val: AwkVal) -> Result<(), String> {
        if idx > MAX_AWK_FIELD_IDX {
            return Err(format!(
                "awk: field index {idx} exceeds maximum ({MAX_AWK_FIELD_IDX})"
            ));
        }
        if idx == 0 {
            let s = val.to_awk_str().into_owned();
            self.split_fields(&s);
            return Ok(());
        }
        if idx >= self.field_count {
            if self.fields.len() <= idx {
                self.fields.resize(idx + 1, AwkVal::Str(String::new()));
            }
            for slot in &mut self.fields[self.field_count..idx] {
                *slot = AwkVal::Str(String::new());
            }
            self.field_count = idx + 1;
        }
        self.fields[idx] = val;
        let rebuilt = self.joined_fields()?;
        if self.field_count == 0 {
            self.fields.push(AwkVal::Str(rebuilt));
            self.field_count = 1;
        } else {
            self.fields[0] = AwkVal::from_input(rebuilt);
        }
        self.pinned &= !awk_pin("NF");
        Ok(())
    }

    /// `$0` as rebuilt from its fields.
    fn joined_fields(&self) -> Result<String, String> {
        let fields: Vec<_> = self.fields[1..self.field_count]
            .iter()
            .map(|v| v.to_awk_str())
            .collect();
        let separators = self.ofs.len().saturating_mul(fields.len().saturating_sub(1));
        self.room_for(fields.iter().map(|f| f.len()).sum::<usize>().saturating_add(separators))?;
        Ok(fields.join(&self.ofs))
    }

    /// Fails when there is no memory left for a new value of `bytes`.
    fn room_for(&self, bytes: usize) -> Result<(), String> {
        if self.memory.allows(bytes) {
            Ok(())
        } else {
            Err(AWK_TOO_MUCH_MEMORY.into())
        }
    }

    /// POSIX `NF = n`: truncates or pads (with empty fields) the record and
    /// rebuilds `$0` with `OFS`; `NF` then keeps tracking the field count.
    fn set_nf(&mut self, val: &AwkVal) -> Result<(), String> {
        let new_nf = awk_record_no_seed(val);
        if new_nf > MAX_AWK_FIELD_IDX {
            return Err(format!(
                "awk: NF value {new_nf} exceeds maximum ({MAX_AWK_FIELD_IDX})"
            ));
        }
        let new_count = new_nf + 1;
        if self.fields.len() < new_count {
            self.fields.resize(new_count, AwkVal::Str(String::new()));
        }
        if new_count > self.field_count {
            for slot in &mut self.fields[self.field_count..new_count] {
                *slot = AwkVal::Str(String::new());
            }
        }
        self.field_count = new_count;
        let rebuilt = self.joined_fields()?;
        self.fields[0] = AwkVal::from_input(rebuilt);
        self.pinned &= !awk_pin("NF");
        self.vars.remove("NF");
        Ok(())
    }

    fn get_var(&self, name: &str) -> AwkVal {
        let pin = awk_pin(name);
        if pin != 0 && (self.pinned & pin) == 0 {
            let n = match name {
                "NR" => self.nr as f64,
                "FNR" => self.fnr as f64,
                _ => self.field_count.saturating_sub(1) as f64,
            };
            return AwkVal::Num(n);
        }
        match name {
            "FS" if !self.vars.contains_key("FS") => AwkVal::Str(self.fs.clone()),
            "OFS" if !self.vars.contains_key("OFS") => AwkVal::Str(self.ofs.clone()),
            "ORS" if !self.vars.contains_key("ORS") => AwkVal::Str(self.ors.clone()),
            "RS" if !self.vars.contains_key("RS") => AwkVal::Str(self.rs.to_string()),
            "RSTART" | "RLENGTH" if !self.vars.contains_key(name) => AwkVal::Num(0.0),
            "SUBSEP" if !self.vars.contains_key("SUBSEP") => AwkVal::Str(self.subsep.clone()),
            _ => self.vars.get(name).cloned().unwrap_or(AwkVal::Uninit),
        }
    }

    fn set_var(&mut self, name: String, val: AwkVal) {
        self.pinned |= awk_pin(&name);
        if name == "FS" {
            self.fs = val.to_awk_str().into_owned();
        } else if name == "OFS" {
            self.ofs = val.to_awk_str().into_owned();
        } else if name == "ORS" {
            self.ors = val.to_awk_str().into_owned();
        } else if name == "RS" {
            self.rs = val.to_awk_str().chars().next().unwrap_or('\n');
        } else if name == "SUBSEP" {
            self.subsep = val.to_awk_str().into_owned();
        } else if name == "NR" {
            self.nr = awk_record_no_seed(&val);
        } else if name == "FNR" {
            self.fnr = awk_record_no_seed(&val);
        }
        self.vars.insert(name, val);
    }

    fn get_arr(&self, name: &str, key: &str) -> AwkVal {
        self.arrays
            .get(name)
            .and_then(|m| m.get(key))
            .cloned()
            .unwrap_or(AwkVal::Uninit)
    }

    fn set_arr(&mut self, name: &str, key: String, val: AwkVal) {
        self.arrays.entry(name.to_string()).or_default().insert(key, val);
    }

    fn match_regex(&mut self, pat: &str, hay: &str) -> Result<bool, String> {
        let rm = self.get_or_compile_regex(pat)?;
        Ok(rm.is_match(hay.as_bytes()).unwrap_or(false))
    }

    fn eval_keys(&mut self, keys: &[AwkExpr], depth: usize) -> Result<String, String> {
        if keys.len() == 1 {
            return Ok(self.eval_expr(&keys[0], depth + 1)?.to_awk_str().into_owned());
        }
        let mut parts = Vec::with_capacity(keys.len());
        for k in keys {
            parts.push(self.eval_expr(k, depth + 1)?.to_awk_str().into_owned());
        }
        Ok(parts.join(&self.subsep))
    }

    fn eval_lvalue_get(&mut self, lv: &AwkLValue, depth: usize) -> Result<(AwkVal, Option<String>, Option<usize>), String> {
        match lv {
            AwkLValue::Var(name) => Ok((self.get_var(name), None, None)),
            AwkLValue::Field(idx_expr) => {
                let raw = self.eval_expr(idx_expr, depth + 1)?.as_num();
                let idx = awk_field_number(raw)?;
                Ok((self.field_val(idx), None, Some(idx)))
            }
            AwkLValue::ArrElem { arr, keys } => {
                let key = self.eval_keys(keys, depth + 1)?;
                let val = self.get_arr(arr, &key);
                Ok((val, Some(key), None))
            }
        }
    }

    fn eval_lvalue_set(
        &mut self,
        lv: &AwkLValue,
        key_opt: Option<String>,
        idx_opt: Option<usize>,
        val: AwkVal,
    ) -> Result<(), String> {
        if let AwkVal::Str(s) | AwkVal::NumStr(s, _) = &val {
            self.room_for(s.len())?;
        }
        match lv {
            AwkLValue::Var(name) if name == "NF" => self.set_nf(&val)?,
            AwkLValue::Var(name) => self.set_var(name.clone(), val),
            AwkLValue::Field(_) => self.set_field(idx_opt.unwrap_or(0), val)?,
            AwkLValue::ArrElem { arr, .. } => self.set_arr(arr, key_opt.unwrap_or_default(), val),
        }
        Ok(())
    }

    fn eval_expr(&mut self, expr: &AwkExpr, depth: usize) -> Result<AwkVal, String> {
        if self.aborted() {
            return Err("awk: aborted".into());
        }
        if depth > MAX_EVAL_DEPTH {
            return Err("awk: expression nesting exceeds maximum depth".into());
        }
        match expr {
            AwkExpr::Num(n) => Ok(AwkVal::Num(*n)),
            AwkExpr::Str(s) => Ok(AwkVal::Str(s.clone())),
            AwkExpr::Regex(r) => {
                let line = self.field_str(0).into_owned();
                let m = self.match_regex(r, &line)?;
                Ok(AwkVal::Num(if m { 1.0 } else { 0.0 }))
            }
            AwkExpr::Var(name) => Ok(self.get_var(name)),
            AwkExpr::Field(idx_expr) => {
                let raw = self.eval_expr(idx_expr, depth + 1)?.as_num();
                Ok(self.field_val(awk_field_number(raw)?))
            }
            AwkExpr::Index { arr, keys } => {
                let key = self.eval_keys(keys, depth + 1)?;
                if !self.arrays.contains_key(arr) {
                    self.arrays.insert(arr.clone(), HashMap::new());
                }
                let elements = self.arrays.get_mut(arr).expect("inserted above");
                Ok(match elements.get(&key) {
                    Some(value) => value.clone(),
                    None => {
                        elements.insert(key, AwkVal::Uninit);
                        AwkVal::Uninit
                    }
                })
            }
            AwkExpr::In { keys, arr } => {
                let key = self.eval_keys(keys, depth + 1)?;
                let has = self.arrays.get(arr).is_some_and(|m| m.contains_key(&key));
                Ok(AwkVal::Num(if has { 1.0 } else { 0.0 }))
            }
            AwkExpr::Unary { op, expr } => {
                let v = self.eval_expr(expr, depth + 1)?;
                Ok(match op {
                    AwkUnaryOp::Neg => AwkVal::Num(-v.as_num()),
                    AwkUnaryOp::Pos => AwkVal::Num(v.as_num()),
                    AwkUnaryOp::Not => AwkVal::Num(if v.is_truthy() { 0.0 } else { 1.0 }),
                })
            }
            AwkExpr::PreInc { target, delta } => {
                let (cur, key_opt, idx_opt) = self.eval_lvalue_get(target, depth + 1)?;
                let next = AwkVal::Num(cur.as_num() + *delta);
                self.eval_lvalue_set(target, key_opt, idx_opt, next.clone())?;
                Ok(next)
            }
            AwkExpr::PostInc { target, delta } => {
                let (cur, key_opt, idx_opt) = self.eval_lvalue_get(target, depth + 1)?;
                let old_num = cur.as_num();
                let next = AwkVal::Num(old_num + *delta);
                self.eval_lvalue_set(target, key_opt, idx_opt, next)?;
                Ok(AwkVal::Num(old_num))
            }
            AwkExpr::Assign { target, op, rhs } => self.eval_assign(target, *op, rhs, depth),
            AwkExpr::Ternary { cond, then_e, else_e } => {
                if self.eval_expr(cond, depth + 1)?.is_truthy() {
                    self.eval_expr(then_e, depth + 1)
                } else {
                    self.eval_expr(else_e, depth + 1)
                }
            }
            AwkExpr::BinOp { op, lhs, rhs } => self.eval_binop(*op, lhs, rhs, depth),
            AwkExpr::Call { name, args } => self.call_builtin(name, args, depth + 1),
            AwkExpr::Getline(gl) => {
                self.eval_getline(gl.target.as_ref(), gl.file.as_ref(), depth + 1)
            }
        }
    }

    #[inline(never)]
    fn eval_assign(
        &mut self,
        target: &AwkLValue,
        op: AwkAssignOp,
        rhs: &AwkExpr,
        depth: usize,
    ) -> Result<AwkVal, String> {
        if op == AwkAssignOp::Assign {
            let rval = self.eval_expr(rhs, depth + 1)?;
            let (_, key_opt, idx_opt) = self.eval_lvalue_get(target, depth + 1)?;
            self.eval_lvalue_set(target, key_opt, idx_opt, rval.clone())?;
            Ok(rval)
        } else {
            let (cur, key_opt, idx_opt) = self.eval_lvalue_get(target, depth + 1)?;
            let rval = self.eval_expr(rhs, depth + 1)?;
            let a = cur.as_num();
            let b = rval.as_num();
            let v = match op {
                AwkAssignOp::Add => a + b,
                AwkAssignOp::Sub => a - b,
                AwkAssignOp::Mul => a * b,
                AwkAssignOp::Div => {
                    if b == 0.0 {
                        return Err("awk: division by zero".into());
                    }
                    a / b
                }
                AwkAssignOp::Mod => {
                    if b == 0.0 {
                        return Err("awk: modulo by zero".into());
                    }
                    a % b
                }
                AwkAssignOp::Pow => a.powf(b),
                AwkAssignOp::Assign => unreachable!(),
            };
            let nv = AwkVal::Num(awk_nan_sign(v, a, b));
            self.eval_lvalue_set(target, key_opt, idx_opt, nv.clone())?;
            Ok(nv)
        }
    }

    #[inline(never)]
    fn eval_binop(
        &mut self,
        op: AwkBinOp,
        lhs: &AwkExpr,
        rhs: &AwkExpr,
        depth: usize,
    ) -> Result<AwkVal, String> {
        match op {
            AwkBinOp::Or => {
                if self.eval_expr(lhs, depth + 1)?.is_truthy() {
                    Ok(AwkVal::Num(1.0))
                } else {
                    Ok(AwkVal::Num(if self.eval_expr(rhs, depth + 1)?.is_truthy() {
                        1.0
                    } else {
                        0.0
                    }))
                }
            }
            AwkBinOp::And => {
                if !self.eval_expr(lhs, depth + 1)?.is_truthy() {
                    Ok(AwkVal::Num(0.0))
                } else {
                    Ok(AwkVal::Num(if self.eval_expr(rhs, depth + 1)?.is_truthy() {
                        1.0
                    } else {
                        0.0
                    }))
                }
            }
            AwkBinOp::Match | AwkBinOp::NotMatch => {
                let lv = self.eval_expr(lhs, depth + 1)?.to_awk_str().into_owned();
                let pat = match rhs {
                    AwkExpr::Regex(r) => r.clone(),
                    _ => self.eval_expr(rhs, depth + 1)?.to_awk_str().into_owned(),
                };
                let matched = self.match_regex(&pat, &lv)?;
                let ok = if op == AwkBinOp::Match { matched } else { !matched };
                Ok(AwkVal::Num(if ok { 1.0 } else { 0.0 }))
            }
            AwkBinOp::Concat => {
                let l = self.eval_expr(lhs, depth + 1)?.to_awk_str().into_owned();
                let r = self.eval_expr(rhs, depth + 1)?.to_awk_str().into_owned();
                self.room_for(l.len() + r.len())?;
                Ok(AwkVal::Str(format!("{l}{r}")))
            }
            AwkBinOp::Lt | AwkBinOp::Le | AwkBinOp::Eq | AwkBinOp::Ne | AwkBinOp::Ge | AwkBinOp::Gt => {
                let l = self.eval_expr(lhs, depth + 1)?;
                let r = self.eval_expr(rhs, depth + 1)?;
                let ord = awk_cmp(&l, &r);
                let res = match op {
                    AwkBinOp::Lt => ord == std::cmp::Ordering::Less,
                    AwkBinOp::Le => ord != std::cmp::Ordering::Greater,
                    AwkBinOp::Eq => ord == std::cmp::Ordering::Equal,
                    AwkBinOp::Ne => ord != std::cmp::Ordering::Equal,
                    AwkBinOp::Ge => ord != std::cmp::Ordering::Less,
                    AwkBinOp::Gt => ord == std::cmp::Ordering::Greater,
                    _ => false,
                };
                Ok(AwkVal::Num(if res { 1.0 } else { 0.0 }))
            }
            AwkBinOp::Add | AwkBinOp::Sub | AwkBinOp::Mul | AwkBinOp::Div | AwkBinOp::Mod | AwkBinOp::Pow => {
                let a = self.eval_expr(lhs, depth + 1)?.as_num();
                let b = self.eval_expr(rhs, depth + 1)?.as_num();
                let v = match op {
                    AwkBinOp::Add => a + b,
                    AwkBinOp::Sub => a - b,
                    AwkBinOp::Mul => a * b,
                    AwkBinOp::Div => {
                        if b == 0.0 {
                            return Err("awk: division by zero".into());
                        }
                        a / b
                    }
                    AwkBinOp::Mod => {
                        if b == 0.0 {
                            return Err("awk: modulo by zero".into());
                        }
                        a % b
                    }
                    AwkBinOp::Pow => a.powf(b),
                    _ => unreachable!(),
                };
                Ok(AwkVal::Num(awk_nan_sign(v, a, b)))
            }
        }
    }

    #[inline(never)]
    fn call_builtin_io(
        &mut self,
        name: &str,
        args: &[AwkExpr],
        depth: usize,
    ) -> Result<AwkVal, String> {
        match name {
            "close" => {
                let Some(arg) = args.first() else {
                    return Err("awk: close requires a file name argument".into());
                };
                let stream = self.eval_expr(arg, depth + 1)?.to_awk_str().into_owned();
                Ok(AwkVal::Num(f64::from(self.close_stream(&stream))))
            }
            "fflush" => {
                let stream = match args.first() {
                    Some(arg) => Some(self.eval_expr(arg, depth + 1)?.to_awk_str().into_owned()),
                    None => None,
                };
                let status = self.flush_streams(stream.as_deref());
                Ok(AwkVal::Num(f64::from(status)))
            }
            _ => unreachable!(),
        }
    }

    fn call_builtin(&mut self, name: &str, args: &[AwkExpr], depth: usize) -> Result<AwkVal, String> {
        if matches!(name, "close" | "fflush") {
            return self.call_builtin_io(name, args, depth);
        }
        self.call_builtin_std(name, args, depth)
    }

    #[inline(never)]
    fn call_builtin_std(&mut self, name: &str, args: &[AwkExpr], depth: usize) -> Result<AwkVal, String> {
        match name {
            "length" => {
                if let Some(AwkExpr::Var(arr_name)) = args.first() {
                    if args.len() == 1 && self.arrays.contains_key(arr_name) {
                        return Ok(AwkVal::Num(self.arrays[arr_name].len() as f64));
                    }
                }
                let s = if let Some(arg) = args.first() {
                    self.eval_expr(arg, depth + 1)?.to_awk_str().into_owned()
                } else {
                    self.field_str(0).into_owned()
                };
                Ok(AwkVal::Num(s.chars().count() as f64))
            }
            "tolower" => {
                // C maps one character to one character: `İ` to `i`, and every `Σ` to `σ`.
                // Roman numerals and circled letters are no letters to C.
                let lower = |c: char| match c {
                    '\u{2160}'..='\u{217F}' | '\u{24B6}'..='\u{24E9}' => Some(c),
                    _ => c.to_lowercase().next(),
                };
                let s = match args.first() {
                    Some(a) => {
                        let value = self.eval_expr(a, depth + 1)?;
                        value.to_awk_str().chars().filter_map(lower).collect()
                    }
                    None => self.field_str(0).chars().filter_map(lower).collect(),
                };
                Ok(AwkVal::Str(s))
            }
            "toupper" => {
                // A character without a single capital form stays: `ß`, not `SS`.
                let upper = |c: char| {
                    if matches!(c, '\u{2160}'..='\u{217F}' | '\u{24B6}'..='\u{24E9}') {
                        return c;
                    }
                    let mut capitals = c.to_uppercase();
                    capitals.next().filter(|_| capitals.len() == 0).unwrap_or(c)
                };
                let s = match args.first() {
                    Some(a) => {
                        let value = self.eval_expr(a, depth + 1)?;
                        value.to_awk_str().chars().map(upper).collect()
                    }
                    None => self.field_str(0).chars().map(upper).collect(),
                };
                Ok(AwkVal::Str(s))
            }
            "int" => {
                let v = match args.first() {
                    Some(a) => self.eval_expr(a, depth + 1)?.as_num().trunc(),
                    None => 0.0,
                };
                Ok(AwkVal::Num(v))
            }
            "sqrt" | "exp" | "log" | "sin" | "cos" | "atan2" => {
                let mut values = [0.0f64; 2];
                for (slot, a) in values.iter_mut().zip(args) {
                    *slot = self.eval_expr(a, depth + 1)?.as_num();
                }
                let [x, y] = values;
                let v = match name {
                    "sqrt" => x.sqrt(),
                    "exp" => x.exp(),
                    "log" => x.ln(),
                    "sin" => x.sin(),
                    "cos" => x.cos(),
                    _ => x.atan2(y),
                };
                Ok(AwkVal::Num(awk_nan_sign(v, x, y)))
            }
            "sprintf" => {
                let Some(fmt_e) = args.first() else {
                    return Err("awk: sprintf requires a format string".into());
                };
                let fmt = self.eval_expr(fmt_e, depth + 1)?.to_awk_str().into_owned();
                let mut vals = Vec::with_capacity(args.len().saturating_sub(1));
                for a in &args[1..] {
                    vals.push(self.eval_expr(a, depth + 1)?);
                }
                Ok(AwkVal::Str(awk_format(&fmt, &vals)?))
            }
            "substr" => {
                if args.len() < 2 {
                    return Err("awk: substr requires at least 2 arguments".into());
                }
                let s = self.eval_expr(&args[0], depth + 1)?.to_awk_str().into_owned();
                let raw_start = self.eval_expr(&args[1], depth + 1)?.as_num() as isize;
                let start = raw_start.max(1) as usize - 1;
                let len = if let Some(le) = args.get(2) {
                    Some((self.eval_expr(le, depth + 1)?.as_num() as isize).max(0) as usize)
                } else {
                    None
                };
                let chars: Vec<char> = s.chars().collect();
                let sub = if start >= chars.len() {
                    String::new()
                } else if let Some(l) = len {
                    let end = start.saturating_add(l).min(chars.len());
                    chars[start..end].iter().collect()
                } else {
                    chars[start..].iter().collect()
                };
                Ok(AwkVal::Str(sub))
            }
            "index" => {
                if args.len() < 2 {
                    return Err("awk: index requires 2 arguments".into());
                }
                let hay = self.eval_expr(&args[0], depth + 1)?.to_awk_str().into_owned();
                let needle = self.eval_expr(&args[1], depth + 1)?.to_awk_str().into_owned();
                let pos = hay
                    .find(&needle)
                    .map(|b| hay[..b].chars().count() + 1)
                    .unwrap_or(0);
                Ok(AwkVal::Num(pos as f64))
            }
            "match" => {
                if args.len() < 2 {
                    return Err("awk: match requires 2 arguments".into());
                }
                let hay = self.eval_expr(&args[0], depth + 1)?.to_awk_str().into_owned();
                let pat = match &args[1] {
                    AwkExpr::Regex(r) => r.clone(),
                    other => self.eval_expr(other, depth + 1)?.to_awk_str().into_owned(),
                };
                if let Ok(rm) = self.get_or_compile_regex(&pat) {
                    if let Ok(Some(m)) = rm.find(hay.as_bytes()) {
                        if hay.is_char_boundary(m.start()) && hay.is_char_boundary(m.end()) {
                            let rstart = hay[..m.start()].chars().count() + 1;
                            let rlen = hay[m.start()..m.end()].chars().count();
                            self.vars.insert("RSTART".into(), AwkVal::Num(rstart as f64));
                            self.vars.insert("RLENGTH".into(), AwkVal::Num(rlen as f64));
                            return Ok(AwkVal::Num(rstart as f64));
                        }
                    }
                }
                self.vars.insert("RSTART".into(), AwkVal::Num(0.0));
                self.vars.insert("RLENGTH".into(), AwkVal::Num(-1.0));
                Ok(AwkVal::Num(0.0))
            }
            "split" => {
                if args.len() < 2 {
                    return Err("awk: split requires at least 2 arguments".into());
                }
                let s = self.eval_expr(&args[0], depth + 1)?.to_awk_str().into_owned();
                let AwkExpr::Var(arr_name) = &args[1] else {
                    return Err("awk: split second argument must be an array".into());
                };
                let (sep, force_regex) = match args.get(2) {
                    Some(AwkExpr::Regex(r)) => (r.clone(), true),
                    Some(other) => (self.eval_expr(other, depth + 1)?.to_awk_str().into_owned(), false),
                    None => (self.fs.clone(), false),
                };
                let parts: Vec<String> = if s.is_empty() {
                    Vec::new()
                } else if !force_regex && sep == " " {
                    s.split([' ', '\t', '\n'])
                        .filter(|p| !p.is_empty())
                        .map(|x| x.to_string())
                        .collect()
                } else if !force_regex && sep.chars().count() == 1 {
                    let delim = sep.chars().next().unwrap();
                    s.split(delim).map(|x| x.to_string()).collect()
                } else if let Ok(rm) = self.get_or_compile_regex(&sep) {
                    let mut list = Vec::new();
                    let mut last = 0usize;
                    let _ = rm.find_iter(s.as_bytes(), |m| {
                        // Zero-length matches (`/ */` between letters) separate
                        // nothing: skip them instead of ending the scan early.
                        if m.end() <= m.start() || m.start() < last {
                            return true;
                        }
                        if let Some(seg) = s.get(last..m.start()) {
                            list.push(seg.to_string());
                            last = m.end();
                            return true;
                        }
                        false
                    });
                    list.push(s.get(last..).unwrap_or("").to_string());
                    list
                } else {
                    s.split(&sep).map(|x| x.to_string()).collect()
                };
                let count = parts.len();
                let map = self.arrays.entry(arr_name.clone()).or_default();
                map.clear();
                for (idx, part) in parts.into_iter().enumerate() {
                    map.insert((idx + 1).to_string(), AwkVal::from_input(part));
                }
                Ok(AwkVal::Num(count as f64))
            }
            "gsub" | "sub" => {
                if args.len() < 2 {
                    return Err(format!("awk: {name} requires at least 2 arguments"));
                }
                let global = name == "gsub";
                let pat = match &args[0] {
                    AwkExpr::Regex(r) => r.clone(),
                    other => self.eval_expr(other, depth + 1)?.to_awk_str().into_owned(),
                };
                let repl = self.eval_expr(&args[1], depth + 1)?.to_awk_str().into_owned();

                enum SubTarget {
                    WholeLine,
                    Var(String),
                    Arr(String, String),
                    Field(usize),
                    None,
                }

                let (orig, target_dest) = match args.get(2) {
                    None => (self.field_str(0).into_owned(), SubTarget::WholeLine),
                    Some(AwkExpr::Var(v)) => {
                        (self.get_var(v).to_awk_str().into_owned(), SubTarget::Var(v.clone()))
                    }
                    Some(AwkExpr::Index { arr, keys }) => {
                        let key = self.eval_keys(keys, depth + 1)?;
                        let orig = self.get_arr(arr, &key).to_awk_str().into_owned();
                        (orig, SubTarget::Arr(arr.clone(), key))
                    }
                    Some(AwkExpr::Field(idx_e)) => {
                        let raw = self.eval_expr(idx_e, depth + 1)?.as_num();
                        let idx = awk_field_number(raw)?;
                        (self.field_str(idx).into_owned(), SubTarget::Field(idx))
                    }
                    Some(other) => {
                        (self.eval_expr(other, depth + 1)?.to_awk_str().into_owned(), SubTarget::None)
                    }
                };

                let mut count = 0usize;
                let mut res = String::new();
                let mut fits = true;
                if let Ok(rm) = self.get_or_compile_regex(&pat) {
                    let mut last = 0usize;
                    let whole_matches = repl.matches('&').count();
                    let _ = rm.find_iter(orig.as_bytes(), |m| {
                        let (Some(prefix), Some(matched)) =
                            (orig.get(last..m.start()), orig.get(m.start()..m.end()))
                        else {
                            return false;
                        };
                        let added = repl.len() + whole_matches.saturating_mul(matched.len());
                        fits = self.memory.allows(prefix.len().saturating_add(added));
                        if !fits {
                            return false;
                        }
                        res.push_str(prefix);
                        res.push_str(&expand_awk_sub_repl(&repl, matched));
                        last = m.end();
                        count += 1;
                        global
                    });
                    res.push_str(orig.get(last..).unwrap_or(""));
                } else {
                    res = orig;
                }
                if !fits {
                    return Err(AWK_TOO_MUCH_MEMORY.into());
                }
                if count == 0 {
                    return Ok(AwkVal::Num(0.0));
                }
                match target_dest {
                    SubTarget::WholeLine => self.split_fields(&res),
                    SubTarget::Var(v) if v == "NF" => self.set_nf(&AwkVal::from_input(res))?,
                    SubTarget::Var(v) => self.set_var(v, AwkVal::from_input(res)),
                    SubTarget::Arr(arr, key) => self.set_arr(&arr, key, AwkVal::from_input(res)),
                    SubTarget::Field(idx) => self.set_field(idx, AwkVal::from_input(res))?,
                    SubTarget::None => {}
                }
                Ok(AwkVal::Num(count as f64))
            }
            _ => Err(format!("awk: unsupported function '{name}'")),
        }
    }

    fn exec_block(&mut self, stmts: &[AwkStmt], depth: usize) -> Result<(), String> {
        if depth > MAX_EVAL_DEPTH {
            return Err("awk: statement nesting exceeds maximum depth".into());
        }
        for stmt in stmts {
            if self.next_flag
                || self.exit_code.is_some()
                || self.break_flag
                || self.continue_flag
                || self.aborted()
            {
                break;
            }
            // About what one statement leaves behind, such as a new array element.
            self.room_for(256)?;
            match stmt {
                AwkStmt::Noop => {}
                AwkStmt::Print(exprs, redirect) => {
                    self.exec_output(exprs, redirect.as_deref(), false)?;
                }
                AwkStmt::Printf(exprs, redirect) => {
                    self.exec_output(exprs, redirect.as_deref(), true)?;
                }
                AwkStmt::If { cond, then_b, else_b } => {
                    if self.eval_expr(cond, 0)?.is_truthy() {
                        self.exec_block(then_b, depth + 1)?;
                    } else {
                        self.exec_block(else_b, depth + 1)?;
                    }
                }
                AwkStmt::ForIn { var, arr, body } => {
                    let mut keys: Vec<String> = self
                        .arrays
                        .get(arr)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                    keys.sort();
                    for k in keys {
                        if self.aborted() {
                            break;
                        }
                        self.set_var(var.clone(), AwkVal::from_input(k));
                        self.exec_block(body, depth + 1)?;
                        if self.break_flag {
                            self.break_flag = false;
                            break;
                        }
                        if self.continue_flag {
                            self.continue_flag = false;
                        }
                        if self.next_flag || self.exit_code.is_some() || self.aborted() {
                            break;
                        }
                    }
                }
                AwkStmt::ForC { init, cond, step, body } => {
                    if let Some(init_stmt) = init {
                        self.exec_block(std::slice::from_ref(init_stmt.as_ref()), depth + 1)?;
                    }
                    let mut guard = 0usize;
                    while guard < 100_000_000 {
                        if self.next_flag || self.exit_code.is_some() || self.aborted() {
                            break;
                        }
                        if let Some(c) = cond {
                            if !self.eval_expr(c, 0)?.is_truthy() {
                                break;
                            }
                        }
                        self.exec_block(body, depth + 1)?;
                        if self.break_flag {
                            self.break_flag = false;
                            break;
                        }
                        if self.continue_flag {
                            self.continue_flag = false;
                        }
                        if self.next_flag || self.exit_code.is_some() || self.aborted() {
                            break;
                        }
                        if let Some(step_stmt) = step {
                            self.exec_block(std::slice::from_ref(step_stmt.as_ref()), depth + 1)?;
                        }
                        guard += 1;
                    }
                    if guard >= 100_000_000 && !self.aborted() {
                        return Err("awk: loop iteration limit exceeded".into());
                    }
                }
                AwkStmt::While { cond, body } => {
                    let mut guard = 0usize;
                    while guard < 100_000_000 {
                        if self.next_flag || self.exit_code.is_some() || self.aborted() {
                            break;
                        }
                        if !self.eval_expr(cond, 0)?.is_truthy() {
                            break;
                        }
                        self.exec_block(body, depth + 1)?;
                        if self.break_flag {
                            self.break_flag = false;
                            break;
                        }
                        if self.continue_flag {
                            self.continue_flag = false;
                        }
                        guard += 1;
                    }
                    if guard >= 100_000_000 && !self.aborted() {
                        return Err("awk: loop iteration limit exceeded".into());
                    }
                }
                AwkStmt::Delete { arr, keys } => {
                    if let Some(key_exprs) = keys {
                        let key = self.eval_keys(key_exprs, 0)?;
                        if let Some(m) = self.arrays.get_mut(arr) {
                            m.remove(&key);
                        }
                    } else {
                        self.arrays.remove(arr);
                    }
                }
                AwkStmt::Break => self.break_flag = true,
                AwkStmt::Continue => self.continue_flag = true,
                AwkStmt::Next => self.next_flag = true,
                AwkStmt::Exit(code_expr) => {
                    if let Some(e) = code_expr {
                        self.exit_status = self.eval_expr(e, 0)?.as_num() as i32 & 0xff;
                    }
                    self.exit_code = Some(self.exit_status);
                }
                AwkStmt::ExprStmt(expr) => {
                    let _ = self.eval_expr(expr, 0)?;
                }
            }
        }
        Ok(())
    }
}

fn awk_field_number(raw: f64) -> Result<usize, String> {
    if raw <= -1.0 || raw.is_nan() {
        return Err(format!("awk: attempt to access field {}", raw.trunc()));
    }
    Ok(raw as usize)
}

fn awk_pin(name: &str) -> u8 {
    match name {
        "NF" => 1,
        "NR" => 2,
        "FNR" => 4,
        _ => 0,
    }
}

fn awk_record_no_seed(val: &AwkVal) -> usize {
    let n = val.as_num();
    if n.is_finite() && n > 0.0 {
        n as usize
    } else {
        0
    }
}

/// The sign of a fresh "not a number" depends on the processor: x86 sets it, ARM does not. gawk's
/// recorded output has it set, so `sqrt(-1)` prints `-nan` on both.
fn awk_nan_sign(v: f64, a: f64, b: f64) -> f64 {
    if v.is_nan() && !a.is_nan() && !b.is_nan() {
        f64::NAN.copysign(-1.0)
    } else {
        v
    }
}

fn fmt_awk_num(v: f64) -> String {
    let v = norm_zero(v);
    if v.is_nan() {
        if v.is_sign_negative() { "-nan" } else { "+nan" }.to_string()
    } else if v.is_infinite() {
        if v < 0.0 { "-inf" } else { "+inf" }.to_string()
    } else if v.fract() == 0.0 {
        format!("{v:.0}")
    } else {
        awk_general(v)
    }
}

fn matching_close(toks: &[AwkTok], open_idx: usize, open_sym: &str, close_sym: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        if let AwkTok::Sym(s) = tok {
            if s == open_sym {
                depth += 1;
            } else if s == close_sym {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
        }
    }
    None
}

fn expand_awk_sub_repl(repl: &str, matched: &str) -> String {
    let mut out = String::with_capacity(repl.len());
    let mut chars = repl.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&n) = chars.peek() {
                if n == '&' || n == '\\' {
                    out.push(n);
                    chars.next();
                    continue;
                }
            }
            out.push('\\');
        } else if c == '&' {
            out.push_str(matched);
        } else {
            out.push(c);
        }
    }
    out
}

fn strip_awk_newlines(toks: &[AwkTok]) -> Vec<AwkTok> {
    toks.iter()
        .filter(|t| !matches!(t, AwkTok::Newline))
        .cloned()
        .collect()
}

fn split_top_commas(toks: &[AwkTok]) -> Result<Vec<Vec<AwkTok>>, String> {
    if toks.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut paren = 0i32;
    let mut brack = 0i32;
    for tok in toks {
        if let AwkTok::Sym(s) = tok {
            match s.as_str() {
                "(" => paren += 1,
                ")" => {
                    paren -= 1;
                    if paren < 0 {
                        return Err("awk: unmatched ')'".into());
                    }
                }
                "[" => brack += 1,
                "]" => {
                    brack -= 1;
                    if brack < 0 {
                        return Err("awk: unmatched ']'".into());
                    }
                }
                "," if paren == 0 && brack == 0 => {
                    out.push(std::mem::take(&mut cur));
                    continue;
                }
                _ => {}
            }
        }
        cur.push(tok.clone());
    }
    if paren != 0 || brack != 0 {
        return Err("awk: unmatched delimiter".into());
    }
    out.push(cur);
    Ok(out)
}

fn split_top_semicolons(toks: &[AwkTok]) -> Result<Vec<Vec<AwkTok>>, String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut paren = 0i32;
    let mut brack = 0i32;
    let mut brace = 0i32;
    for tok in toks {
        if let AwkTok::Sym(s) = tok {
            match s.as_str() {
                "(" => paren += 1,
                ")" => paren -= 1,
                "[" => brack += 1,
                "]" => brack -= 1,
                "{" => brace += 1,
                "}" => brace -= 1,
                ";" if paren == 0 && brack == 0 && brace == 0 => {
                    out.push(std::mem::take(&mut cur));
                    continue;
                }
                _ => {}
            }
        }
        cur.push(tok.clone());
    }
    if paren != 0 || brack != 0 || brace != 0 {
        return Err("awk: unmatched delimiter".into());
    }
    out.push(cur);
    Ok(out)
}

fn tokenize_awk(src: &str) -> Result<Vec<AwkTok>, String> {
    awk_tokens(src, false)
}

/// `with_pipes` is for looking at programs that only the real awk runs.
fn awk_tokens(src: &str, with_pipes: bool) -> Result<Vec<AwkTok>, String> {
    let mut toks = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut expect_regex = true;

    while i < bytes.len() {
        let ch = src[i..].chars().next().unwrap();
        if ch == '\n' {
            toks.push(AwkTok::Newline);
            i += 1;
            expect_regex = true;
            continue;
        }
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if ch == '#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == '"' {
            i += 1;
            let start = i;
            let mut esc = false;
            let mut closed = false;
            while i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                i += c.len_utf8();
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err("awk: unterminated string literal".into());
            }
            let s = unescape_awk_string(&src[start..i - 1]);
            toks.push(AwkTok::Str(s));
            expect_regex = false;
            continue;
        }
        if ch == '/' && expect_regex {
            i += 1;
            let mut r = String::new();
            let mut closed = false;
            // awk dialect: inside `[...]` a backslash escapes the next character, so `[\.]`
            // is a one-member class and the `\]` in `[d\]]` does not close it.
            let mut class_state = RegexClassState::new(RegexClassMode::AwkEscapeBackslash);
            while i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                i += c.len_utf8();
                if c == '/' && !class_state.in_class() {
                    closed = true;
                    break;
                } else if c == '\\' && i < bytes.len() {
                    let n = src[i..].chars().next().unwrap();
                    i += n.len_utf8();
                    if n != '/' || class_state.in_class() {
                        r.push('\\');
                    }
                    r.push(n);
                    // The pair is one escaped unit: it is never the class-opening `]`
                    // position and can never open or close a class by itself.
                    class_state.step_escape();
                } else {
                    let next_c = src[i..].chars().next();
                    class_state.step(c, next_c);
                    r.push(c);
                }
            }
            if !closed {
                return Err("awk: unterminated regex literal".into());
            }
            toks.push(AwkTok::Regex(r));
            expect_regex = false;
            continue;
        }
        if ch == '$' {
            i += 1;
            toks.push(AwkTok::Sym("$".to_string()));
            expect_regex = true;
            continue;
        }
        if ch.is_ascii_digit() || (ch == '.' && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit())) {
            let start = i;
            let mut seen_dot = ch == '.';
            i += 1;
            while i < bytes.len() {
                if bytes[i].is_ascii_digit() {
                    i += 1;
                } else if bytes[i] == b'.' && !seen_dot {
                    seen_dot = true;
                    i += 1;
                } else {
                    break;
                }
            }
            if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
                i += 1;
                if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                    i += 1;
                }
                if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                    return Err(format!("awk: invalid number literal '{}'", &src[start..i]));
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let num_str = &src[start..i];
            let n: f64 = num_str
                .parse()
                .map_err(|_| format!("awk: invalid number literal '{num_str}'"))?;
            toks.push(AwkTok::Num(n));
            expect_regex = false;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let id = src[start..i].to_string();
            expect_regex = matches!(
                id.as_str(),
                "print" | "printf" | "return" | "in" | "else" | "do"
            );
            toks.push(AwkTok::Ident(id));
            continue;
        }

        let two = src.get(i..i + 2).unwrap_or("");
        if matches!(
            two,
            "==" | "!="
                | "<="
                | ">="
                | "&&"
                | "||"
                | "++"
                | "--"
                | "+="
                | "-="
                | "*="
                | "/="
                | "%="
                | "^="
                | "!~"
                | ">>"
        ) {
            toks.push(AwkTok::Sym(two.to_string()));
            i += 2;
            expect_regex = !matches!(two, "++" | "--");
            continue;
        }

        if ch == '|' && with_pipes {
            toks.push(AwkTok::Sym("|".to_string()));
            i += 1;
            expect_regex = true;
            continue;
        }
        if ch == '|' {
            // A lone `|` can only be a command pipe; `||` was consumed just above.
            return Err(
                "awk: unsupported in built-in awk: command pipes ('print | cmd', 'cmd | getline'); use the shell's own pipes or a file redirect"
                    .into(),
            );
        }

        if matches!(
            ch,
            '+' | '-' | '*' | '/' | '%' | '^' | '~' | '<' | '>' | '!' | '=' | '?' | ':' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
        ) {
            let sym = ch.to_string();
            i += ch.len_utf8();
            expect_regex = !matches!(sym.as_str(), ")" | "]");
            toks.push(AwkTok::Sym(sym));
        } else {
            return Err(format!("awk: unexpected character '{ch}'"));
        }
    }
    Ok(toks)
}

fn expr_to_lvalue(mut expr: AwkExpr) -> Result<AwkLValue, String> {
    match &mut expr {
        AwkExpr::Var(n) => Ok(AwkLValue::Var(std::mem::take(n))),
        AwkExpr::Field(e) => Ok(AwkLValue::Field(Box::new(std::mem::replace(
            e.as_mut(),
            AwkExpr::Num(0.0),
        )))),
        AwkExpr::Index { arr, keys } => Ok(AwkLValue::ArrElem {
            arr: std::mem::take(arr),
            keys: std::mem::take(keys),
        }),
        _ => Err("awk: invalid lvalue for assignment or increment".into()),
    }
}

struct AwkExprParser<'a> {
    toks: &'a [AwkTok],
    pos: usize,
}

impl<'a> AwkExprParser<'a> {
    fn peek(&self) -> Option<&AwkTok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<&AwkTok> {
        let t = self.toks.get(self.pos);
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn eat_sym(&mut self, s: &str) -> bool {
        if matches!(self.peek(), Some(AwkTok::Sym(sym)) if sym == s) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_sym(&mut self, s: &str, msg: &str) -> Result<(), String> {
        if self.eat_sym(s) {
            Ok(())
        } else {
            Err(msg.to_string())
        }
    }

    fn can_start_concat(&self) -> bool {
        match self.peek() {
            Some(AwkTok::Ident(id)) => !matches!(id.as_str(), "in" | "else"),
            Some(AwkTok::Str(_) | AwkTok::Num(_) | AwkTok::Regex(_)) => true,
            Some(AwkTok::Sym(s)) => matches!(s.as_str(), "$" | "(" | "!" | "++" | "--"),
            _ => false,
        }
    }

    fn check_height(height: usize) -> Result<usize, String> {
        if height > MAX_EVAL_DEPTH {
            Err("awk: expression nesting exceeds maximum depth".into())
        } else {
            Ok(height)
        }
    }

    #[inline(never)]
    fn parse_assign(
        &mut self,
        lhs: AwkExpr,
        lhs_h: usize,
        op: AwkAssignOp,
        depth: usize,
    ) -> Result<(AwkExpr, usize), String> {
        let target = expr_to_lvalue(lhs)?;
        let (rhs, rhs_h) = self.parse_expr(1, depth + 1)?;
        let h = Self::check_height(1 + lhs_h.max(rhs_h))?;
        Ok((
            AwkExpr::Assign {
                target,
                op,
                rhs: Box::new(rhs),
            },
            h,
        ))
    }

    #[inline(never)]
    fn parse_ternary(
        &mut self,
        lhs: AwkExpr,
        lhs_h: usize,
        depth: usize,
    ) -> Result<(AwkExpr, usize), String> {
        let (then_e, then_h) = self.parse_expr(0, depth + 1)?;
        self.expect_sym(":", "awk: expected ':' in ternary expression")?;
        let (else_e, else_h) = self.parse_expr(3, depth + 1)?;
        let h = Self::check_height(1 + lhs_h.max(then_h).max(else_h))?;
        Ok((
            AwkExpr::Ternary {
                cond: Box::new(lhs),
                then_e: Box::new(then_e),
                else_e: Box::new(else_e),
            },
            h,
        ))
    }

    #[inline(never)]
    fn parse_special_infix(
        &mut self,
        lhs: AwkExpr,
        lhs_h: usize,
        depth: usize,
    ) -> Result<(AwkExpr, usize), String> {
        let tok = self
            .peek()
            .ok_or_else(|| "awk: unexpected end of expression".to_string())?;
        match tok {
            AwkTok::Sym(s) => match s.as_str() {
                "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "^=" => {
                    let op = match s.as_str() {
                        "=" => AwkAssignOp::Assign,
                        "+=" => AwkAssignOp::Add,
                        "-=" => AwkAssignOp::Sub,
                        "*=" => AwkAssignOp::Mul,
                        "/=" => AwkAssignOp::Div,
                        "%=" => AwkAssignOp::Mod,
                        _ => AwkAssignOp::Pow,
                    };
                    self.pos += 1;
                    self.parse_assign(lhs, lhs_h, op, depth)
                }
                "?" => {
                    self.pos += 1;
                    self.parse_ternary(lhs, lhs_h, depth)
                }
                other => Err(format!("awk: unexpected token '{other}'")),
            },
            AwkTok::Ident(id) if id == "in" => {
                self.pos += 1;
                let Some(AwkTok::Ident(arr)) = self.next().cloned() else {
                    return Err("awk: expected array name after 'in'".into());
                };
                let h = Self::check_height(1 + lhs_h)?;
                Ok((AwkExpr::In { keys: vec![lhs], arr }, h))
            }
            _ => Err("awk: unexpected token in expression".into()),
        }
    }

    fn parse_expr(&mut self, min_bp: u8, depth: usize) -> Result<(AwkExpr, usize), String> {
        if depth > MAX_EVAL_DEPTH {
            return Err("awk: expression nesting exceeds maximum depth".into());
        }
        let (mut lhs, mut lhs_h) = self.parse_prefix(depth)?;

        while let Some(tok) = self.peek() {
            let binop: Option<(u8, u8, AwkBinOp, bool)> = match tok {
                AwkTok::Sym(s) => match s.as_str() {
                    "||" => Some((5, 6, AwkBinOp::Or, true)),
                    "&&" => Some((7, 8, AwkBinOp::And, true)),
                    "~" => Some((11, 12, AwkBinOp::Match, true)),
                    "!~" => Some((11, 12, AwkBinOp::NotMatch, true)),
                    "<" => Some((13, 14, AwkBinOp::Lt, true)),
                    "<=" => Some((13, 14, AwkBinOp::Le, true)),
                    "==" => Some((13, 14, AwkBinOp::Eq, true)),
                    "!=" => Some((13, 14, AwkBinOp::Ne, true)),
                    ">=" => Some((13, 14, AwkBinOp::Ge, true)),
                    ">" => Some((13, 14, AwkBinOp::Gt, true)),
                    "+" => Some((17, 18, AwkBinOp::Add, true)),
                    "-" => Some((17, 18, AwkBinOp::Sub, true)),
                    "*" => Some((19, 20, AwkBinOp::Mul, true)),
                    "/" => Some((19, 20, AwkBinOp::Div, true)),
                    "%" => Some((19, 20, AwkBinOp::Mod, true)),
                    "^" => Some((23, 22, AwkBinOp::Pow, true)),
                    _ => None,
                },
                _ => None,
            }
            .or_else(|| {
                self.can_start_concat()
                    .then_some((15, 16, AwkBinOp::Concat, false))
            });
            if let Some((l_bp, r_bp, op, consume_tok)) = binop {
                if l_bp < min_bp {
                    break;
                }
                if consume_tok {
                    self.pos += 1;
                }
                let (rhs, rhs_h) = self.parse_expr(r_bp, depth + 1)?;
                lhs_h = Self::check_height(1 + lhs_h.max(rhs_h))?;
                lhs = AwkExpr::BinOp {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                };
                continue;
            }

            let special_bp: Option<u8> = match tok {
                AwkTok::Sym(s) => match s.as_str() {
                    "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "^=" => Some(2),
                    "?" => Some(4),
                    _ => None,
                },
                AwkTok::Ident(id) if id == "in" => Some(9),
                _ => None,
            };
            if let Some(l_bp) = special_bp {
                if l_bp < min_bp {
                    break;
                }
                let taken = std::mem::replace(&mut lhs, AwkExpr::Num(0.0));
                (lhs, lhs_h) = self.parse_special_infix(taken, lhs_h, depth)?;
                continue;
            }
            break;
        }

        Ok((lhs, lhs_h))
    }

    #[inline(never)]
    fn parse_unary(&mut self, op: AwkUnaryOp, depth: usize) -> Result<(AwkExpr, usize), String> {
        let (expr, h) = self.parse_expr(21, depth + 1)?;
        Ok((
            AwkExpr::Unary {
                op,
                expr: Box::new(expr),
            },
            Self::check_height(1 + h)?,
        ))
    }

    #[inline(never)]
    fn parse_pre_inc(&mut self, delta: f64, depth: usize) -> Result<(AwkExpr, usize), String> {
        let (operand, h) = self.parse_atom(false, depth + 1)?;
        let target = expr_to_lvalue(operand)?;
        Ok((AwkExpr::PreInc { target, delta }, Self::check_height(1 + h)?))
    }

    fn parse_prefix(&mut self, depth: usize) -> Result<(AwkExpr, usize), String> {
        if depth > MAX_EVAL_DEPTH {
            return Err("awk: expression nesting exceeds maximum depth".into());
        }
        let (expr, expr_h) = match self.peek() {
            Some(AwkTok::Sym(s)) if matches!(s.as_str(), "-" | "+" | "!") => {
                let op = match s.as_str() {
                    "-" => AwkUnaryOp::Neg,
                    "+" => AwkUnaryOp::Pos,
                    _ => AwkUnaryOp::Not,
                };
                self.pos += 1;
                return self.parse_unary(op, depth);
            }
            Some(AwkTok::Sym(s)) if matches!(s.as_str(), "++" | "--") => {
                let delta = if s == "++" { 1.0 } else { -1.0 };
                self.pos += 1;
                return self.parse_pre_inc(delta, depth);
            }
            Some(AwkTok::Sym(s)) if s == "(" => {
                self.pos += 1;
                self.parse_paren_expr(depth)?
            }
            Some(AwkTok::Ident(_)) => {
                let Some(AwkTok::Ident(name)) = self.next().cloned() else {
                    unreachable!()
                };
                self.parse_ident_atom(name, depth)?
            }
            _ => return self.parse_atom(true, depth),
        };
        if matches!(self.peek(), Some(AwkTok::Sym(s)) if s == "++" || s == "--") {
            self.parse_postfix_inc(expr, expr_h)
        } else {
            Ok((expr, expr_h))
        }
    }

    #[inline(never)]
    fn parse_paren_expr(&mut self, depth: usize) -> Result<(AwkExpr, usize), String> {
        if self.eat_sym(")") {
            return Err("awk: empty '()' in expression".into());
        }
        let (first, first_h) = self.parse_expr(0, depth + 1)?;
        if self.eat_sym(")") {
            return Ok((first, first_h));
        }
        self.parse_paren_tuple_in(first, first_h, depth)
    }

    #[inline(never)]
    fn parse_paren_tuple_in(
        &mut self,
        first: AwkExpr,
        first_h: usize,
        depth: usize,
    ) -> Result<(AwkExpr, usize), String> {
        let mut items = vec![first];
        let mut max_h = first_h;
        while self.eat_sym(",") {
            let (item, h) = self.parse_expr(0, depth + 1)?;
            max_h = max_h.max(h);
            items.push(item);
        }
        self.expect_sym(")", "awk: unmatched '('")?;
        if matches!(self.peek(), Some(AwkTok::Ident(id)) if id == "in") {
            self.pos += 1;
            let Some(AwkTok::Ident(arr)) = self.next().cloned() else {
                return Err("awk: expected array name after 'in'".into());
            };
            Ok((AwkExpr::In { keys: items, arr }, Self::check_height(1 + max_h)?))
        } else {
            Err("awk: unexpected ',' inside parentheses".into())
        }
    }

    #[inline(never)]
    fn parse_call_args(&mut self, name: String, depth: usize) -> Result<(AwkExpr, usize), String> {
        let mut args = Vec::new();
        let mut max_h = 0usize;
        if !self.eat_sym(")") {
            loop {
                let (arg, h) = self.parse_expr(0, depth + 1)?;
                max_h = max_h.max(h);
                args.push(arg);
                if self.eat_sym(",") {
                    continue;
                }
                self.expect_sym(")", &format!("awk: unmatched '(' in {name}(...)"))?;
                break;
            }
        }
        let h = if args.is_empty() {
            1
        } else {
            Self::check_height(1 + max_h)?
        };
        Ok((AwkExpr::Call { name, args }, h))
    }

    #[inline(never)]
    fn parse_subscript_keys(
        &mut self,
        name: String,
        depth: usize,
    ) -> Result<(AwkExpr, usize), String> {
        let mut keys = Vec::new();
        let mut max_h = 0usize;
        if self.eat_sym("]") {
            return Err(format!("awk: empty subscript in {name}[]"));
        }
        loop {
            let (k, h) = self.parse_expr(0, depth + 1)?;
            max_h = max_h.max(h);
            keys.push(k);
            if self.eat_sym(",") {
                continue;
            }
            self.expect_sym("]", &format!("awk: unmatched '[' in {name}[...]"))?;
            break;
        }
        Ok((AwkExpr::Index { arr: name, keys }, Self::check_height(1 + max_h)?))
    }

    /// `getline`, `getline lvalue`, `getline < file`, `getline lvalue < file` (the keyword
    /// itself is already consumed). The file operand binds tighter than concatenation and
    /// comparison, so `(getline line < dir "/" name) > 0` reads from `dir` exactly as in
    /// gawk and one-true-awk; parenthesize a concatenated file name.
    #[inline(never)]
    fn parse_getline(&mut self, depth: usize) -> Result<(AwkExpr, usize), String> {
        let mut height = 0usize;
        let has_target = match self.peek() {
            Some(AwkTok::Ident(id)) => !matches!(id.as_str(), "in" | "else" | "getline"),
            Some(AwkTok::Sym(s)) => s == "$",
            _ => false,
        };
        let target = if has_target {
            let (operand, h) = self.parse_atom(false, depth + 2)?;
            height = height.max(h);
            Some(expr_to_lvalue(operand)?)
        } else {
            None
        };
        let file = if self.eat_sym("<") {
            let (file_expr, h) = self.parse_expr(17, depth + 2)?;
            height = height.max(h);
            Some(file_expr)
        } else {
            None
        };
        Ok((
            AwkExpr::Getline(Box::new(AwkGetlineExpr { target, file })),
            Self::check_height(1 + height)?,
        ))
    }

    #[inline(never)]
    fn parse_ident_atom(&mut self, name: String, depth: usize) -> Result<(AwkExpr, usize), String> {
        if matches!(name.as_str(), "in" | "else") {
            return Err(format!("awk: unexpected keyword '{name}'"));
        }
        if name == "getline" {
            return self.parse_getline(depth);
        }
        if self.eat_sym("(") {
            self.parse_call_args(name, depth)
        } else if name == "length" {
            Ok((
                AwkExpr::Call {
                    name,
                    args: Vec::new(),
                },
                1,
            ))
        } else if self.eat_sym("[") {
            self.parse_subscript_keys(name, depth)
        } else {
            Ok((AwkExpr::Var(name), 1))
        }
    }

    #[inline(never)]
    fn parse_other_atom(&mut self, depth: usize) -> Result<(AwkExpr, usize), String> {
        let tok = self
            .next()
            .cloned()
            .ok_or_else(|| "awk: unexpected end of expression".to_string())?;
        match tok {
            AwkTok::Num(n) => Ok((AwkExpr::Num(n), 1)),
            AwkTok::Str(s) => Ok((AwkExpr::Str(s), 1)),
            AwkTok::Regex(r) => Ok((AwkExpr::Regex(r), 1)),
            AwkTok::Sym(s) if s == "$" => {
                let (inner, h) = self.parse_atom(false, depth + 1)?;
                Ok((AwkExpr::Field(Box::new(inner)), Self::check_height(1 + h)?))
            }
            AwkTok::Ident(name) => self.parse_ident_atom(name, depth),
            AwkTok::Sym(s) => Err(format!("awk: unexpected token '{s}'")),
            AwkTok::Newline => Err("awk: unexpected newline in expression".into()),
        }
    }

    #[inline(never)]
    fn parse_postfix_inc(
        &mut self,
        mut expr: AwkExpr,
        mut expr_h: usize,
    ) -> Result<(AwkExpr, usize), String> {
        while let Some(AwkTok::Sym(s)) = self.peek() {
            if s == "++" || s == "--" {
                let delta = if s == "++" { 1.0 } else { -1.0 };
                self.pos += 1;
                let target = expr_to_lvalue(expr)?;
                expr_h = Self::check_height(1 + expr_h)?;
                expr = AwkExpr::PostInc { target, delta };
            } else {
                break;
            }
        }
        Ok((expr, expr_h))
    }

    fn parse_atom(&mut self, allow_postfix_inc: bool, depth: usize) -> Result<(AwkExpr, usize), String> {
        if depth > MAX_EVAL_DEPTH {
            return Err("awk: expression nesting exceeds maximum depth".into());
        }
        let (expr, expr_h) = if self.eat_sym("(") {
            self.parse_paren_expr(depth)?
        } else {
            self.parse_other_atom(depth)?
        };

        if allow_postfix_inc
            && matches!(self.peek(), Some(AwkTok::Sym(s)) if s == "++" || s == "--")
        {
            self.parse_postfix_inc(expr, expr_h)
        } else {
            Ok((expr, expr_h))
        }
    }
}

fn parse_awk_expr(toks: &[AwkTok]) -> Result<AwkExpr, String> {
    if toks.is_empty() {
        return Err("awk: empty expression".into());
    }
    let mut parser = AwkExprParser { toks, pos: 0 };
    let (expr, _height) = parser.parse_expr(0, 0)?;
    if parser.pos < parser.toks.len() {
        return Err("awk: unexpected trailing tokens in expression".into());
    }
    Ok(expr)
}

fn parse_awk_program(src: &str) -> Result<Vec<AwkRule>, String> {
    let toks = tokenize_awk(src)?;
    let mut rules = Vec::new();
    let mut i = 0;

    while i < toks.len() {
        while matches!(toks.get(i), Some(AwkTok::Sym(s)) if s == ";")
            || matches!(toks.get(i), Some(AwkTok::Newline))
        {
            i += 1;
        }
        if i >= toks.len() {
            break;
        }
        if matches!(toks.get(i), Some(AwkTok::Sym(s)) if s == "}") {
            return Err("awk: unmatched '}'".into());
        }

        let pat = if matches!(toks.get(i), Some(AwkTok::Ident(id)) if id == "BEGIN") {
            i += 1;
            while matches!(toks.get(i), Some(AwkTok::Newline)) {
                i += 1;
            }
            if !matches!(toks.get(i), Some(AwkTok::Sym(s)) if s == "{") {
                return Err("awk: BEGIN requires an action block '{...}'".into());
            }
            AwkPat::Begin
        } else if matches!(toks.get(i), Some(AwkTok::Ident(id)) if id == "END") {
            i += 1;
            while matches!(toks.get(i), Some(AwkTok::Newline)) {
                i += 1;
            }
            if !matches!(toks.get(i), Some(AwkTok::Sym(s)) if s == "{") {
                return Err("awk: END requires an action block '{...}'".into());
            }
            AwkPat::End
        } else if matches!(toks.get(i), Some(AwkTok::Sym(s)) if s == "{") {
            AwkPat::Always
        } else {
            let mut pat_toks = Vec::new();
            let mut paren = 0i32;
            let mut brack = 0i32;
            while i < toks.len() {
                if paren == 0 && brack == 0 && matches!(&toks[i], AwkTok::Sym(s) if s == "{") {
                    break;
                }
                if paren == 0
                    && brack == 0
                    && (matches!(&toks[i], AwkTok::Sym(s) if s == ";")
                        || matches!(&toks[i], AwkTok::Newline))
                {
                    let cont = pat_toks.last().is_some_and(
                        |t| matches!(t, AwkTok::Sym(s) if matches!(s.as_str(), "," | "&&" | "||")),
                    );
                    if cont {
                        i += 1;
                        continue;
                    }
                    break;
                }
                if let AwkTok::Sym(s) = &toks[i] {
                    match s.as_str() {
                        "(" => paren += 1,
                        ")" => paren -= 1,
                        "[" => brack += 1,
                        "]" => brack -= 1,
                        _ => {}
                    }
                }
                if !matches!(&toks[i], AwkTok::Newline) {
                    pat_toks.push(toks[i].clone());
                }
                i += 1;
            }
            if paren != 0 || brack != 0 {
                return Err("awk: unmatched delimiter in pattern".into());
            }
            let parts = split_top_commas(&pat_toks)?;
            if parts.len() == 2 {
                if parts[0].is_empty() || parts[1].is_empty() {
                    return Err("awk: invalid range pattern".into());
                }
                let start_e = parse_awk_expr(&parts[0])?;
                let end_e = parse_awk_expr(&parts[1])?;
                AwkPat::Range(start_e, end_e)
            } else if parts.len() > 2 {
                return Err("awk: invalid range pattern with multiple commas".into());
            } else if pat_toks.len() == 1 {
                if let AwkTok::Regex(r) = &pat_toks[0] {
                    let rm = RegexMatcherBuilder::new()
                        .dot_matches_new_line(true)
                        .build(r)
                        .map_err(|e| format!("awk: invalid regex /{r}/: {e}"))?;
                    AwkPat::Regex(rm)
                } else {
                    AwkPat::Expr(parse_awk_expr(&pat_toks)?)
                }
            } else {
                AwkPat::Expr(parse_awk_expr(&pat_toks)?)
            }
        };

        if matches!(toks.get(i), Some(AwkTok::Sym(s)) if s == "{") {
            let end = matching_close(&toks, i, "{", "}").ok_or("awk: unmatched '{'")?;
            let body = parse_awk_stmts(&toks[i + 1..end], 0)?;
            rules.push(AwkRule { pat, body });
            i = end + 1;
        } else {
            rules.push(AwkRule {
                pat,
                body: vec![AwkStmt::Print(Vec::new(), None)],
            });
            if matches!(toks.get(i), Some(AwkTok::Sym(s)) if s == ";")
                || matches!(toks.get(i), Some(AwkTok::Newline))
            {
                i += 1;
            }
        }
    }
    Ok(rules)
}

fn parse_awk_stmts(toks: &[AwkTok], depth: usize) -> Result<Vec<AwkStmt>, String> {
    if depth > MAX_EVAL_DEPTH {
        return Err("awk: statement nesting exceeds maximum depth".into());
    }
    let mut stmts = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        while matches!(toks.get(i), Some(AwkTok::Sym(s)) if s == ";")
            || matches!(toks.get(i), Some(AwkTok::Newline))
        {
            i += 1;
        }
        if i >= toks.len() {
            break;
        }
        let (stmt, next_i) = parse_one_awk_stmt(toks, i, depth)?;
        stmts.push(stmt);
        i = next_i;
    }
    Ok(stmts)
}

fn parse_one_awk_stmt(toks: &[AwkTok], i: usize, depth: usize) -> Result<(AwkStmt, usize), String> {
    if depth > MAX_EVAL_DEPTH {
        return Err("awk: statement nesting exceeds maximum depth".into());
    }
    if matches!(&toks[i], AwkTok::Ident(id) if id == "if") {
        if !matches!(toks.get(i + 1), Some(AwkTok::Sym(s)) if s == "(") {
            return Err("awk: expected '(' after if".into());
        }
        let c_end = matching_close(toks, i + 1, "(", ")").ok_or("awk: unmatched '(' in if")?;
        let cond = parse_awk_expr(&strip_awk_newlines(&toks[i + 2..c_end]))?;
        let (then_b, mut after) = parse_single_or_block(toks, c_end + 1, depth + 1)?;
        let mut lookahead = after;
        while matches!(toks.get(lookahead), Some(AwkTok::Sym(s)) if s == ";")
            || matches!(toks.get(lookahead), Some(AwkTok::Newline))
        {
            lookahead += 1;
        }
        let mut else_b = Vec::new();
        if matches!(toks.get(lookahead), Some(AwkTok::Ident(id)) if id == "else") {
            let (eb, e_after) = parse_single_or_block(toks, lookahead + 1, depth + 1)?;
            else_b = eb;
            after = e_after;
        }
        return Ok((AwkStmt::If { cond, then_b, else_b }, after));
    }

    if matches!(&toks[i], AwkTok::Ident(id) if id == "while") {
        if !matches!(toks.get(i + 1), Some(AwkTok::Sym(s)) if s == "(") {
            return Err("awk: expected '(' after while".into());
        }
        let c_end = matching_close(toks, i + 1, "(", ")").ok_or("awk: unmatched '(' in while")?;
        let cond = parse_awk_expr(&strip_awk_newlines(&toks[i + 2..c_end]))?;
        let (body, after) = parse_single_or_block(toks, c_end + 1, depth + 1)?;
        return Ok((AwkStmt::While { cond, body }, after));
    }

    if matches!(&toks[i], AwkTok::Ident(id) if id == "for") {
        if !matches!(toks.get(i + 1), Some(AwkTok::Sym(s)) if s == "(") {
            return Err("awk: expected '(' after for".into());
        }
        let c_end = matching_close(toks, i + 1, "(", ")").ok_or("awk: unmatched '(' in for")?;
        let header = strip_awk_newlines(&toks[i + 2..c_end]);
        let (body, after) = parse_single_or_block(toks, c_end + 1, depth + 1)?;
        if header.len() == 3 {
            if let (AwkTok::Ident(v), AwkTok::Ident(kw), AwkTok::Ident(arr)) =
                (&header[0], &header[1], &header[2])
            {
                if kw == "in" {
                    return Ok((
                        AwkStmt::ForIn {
                            var: v.clone(),
                            arr: arr.clone(),
                            body,
                        },
                        after,
                    ));
                }
            }
        }
        let parts = split_top_semicolons(&header)?;
        if parts.len() != 3 {
            return Err("awk: malformed for(...) header".into());
        }
        let init = if parts[0].is_empty() {
            None
        } else {
            Some(Box::new(parse_awk_simple(&parts[0])?))
        };
        let cond = if parts[1].is_empty() {
            None
        } else {
            Some(parse_awk_expr(&parts[1])?)
        };
        let step = if parts[2].is_empty() {
            None
        } else {
            Some(Box::new(parse_awk_simple(&parts[2])?))
        };
        return Ok((AwkStmt::ForC { init, cond, step, body }, after));
    }

    if matches!(&toks[i], AwkTok::Sym(s) if s == "{") {
        let end = matching_close(toks, i, "{", "}").ok_or("awk: unmatched '{'")?;
        let nested = parse_awk_stmts(&toks[i + 1..end], depth + 1)?;
        return Ok((
            AwkStmt::If {
                cond: AwkExpr::Num(1.0),
                then_b: nested,
                else_b: Vec::new(),
            },
            end + 1,
        ));
    }

    let mut end = i;
    let mut paren = 0i32;
    let mut brack = 0i32;
    while end < toks.len() {
        match &toks[end] {
            AwkTok::Sym(s) if s == "(" => paren += 1,
            AwkTok::Sym(s) if s == ")" => {
                paren -= 1;
                if paren < 0 {
                    return Err("awk: unmatched ')'".into());
                }
            }
            AwkTok::Sym(s) if s == "[" => brack += 1,
            AwkTok::Sym(s) if s == "]" => {
                brack -= 1;
                if brack < 0 {
                    return Err("awk: unmatched ']'".into());
                }
            }
            AwkTok::Sym(s) if (s == ";" || s == "}") && paren == 0 && brack == 0 => break,
            AwkTok::Newline if paren == 0 && brack == 0 => {
                let cont = end > i
                    && matches!(
                        toks.get(end - 1),
                        Some(AwkTok::Sym(s)) if matches!(s.as_str(), "," | "&&" | "||" | "?" | ":")
                    );
                if !cont {
                    break;
                }
            }
            _ => {}
        }
        end += 1;
    }
    if paren != 0 || brack != 0 {
        return Err("awk: unmatched delimiter in statement".into());
    }
    if end == i {
        return Err("awk: unexpected token in statement".into());
    }
    let clean_stmt_toks = strip_awk_newlines(&toks[i..end]);
    let stmt = if clean_stmt_toks.is_empty() {
        AwkStmt::Noop
    } else {
        parse_awk_simple(&clean_stmt_toks)?
    };
    let next_i = if matches!(toks.get(end), Some(AwkTok::Sym(s)) if s == ";")
        || matches!(toks.get(end), Some(AwkTok::Newline))
    {
        end + 1
    } else {
        end
    };
    Ok((stmt, next_i))
}

fn parse_single_or_block(
    toks: &[AwkTok],
    mut idx: usize,
    depth: usize,
) -> Result<(Vec<AwkStmt>, usize), String> {
    if depth > MAX_EVAL_DEPTH {
        return Err("awk: statement nesting exceeds maximum depth".into());
    }
    while matches!(toks.get(idx), Some(AwkTok::Newline)) {
        idx += 1;
    }
    if matches!(toks.get(idx), Some(AwkTok::Sym(s)) if s == "{") {
        let end = matching_close(toks, idx, "{", "}").ok_or("awk: unmatched '{'")?;
        Ok((parse_awk_stmts(&toks[idx + 1..end], depth + 1)?, end + 1))
    } else if idx < toks.len() {
        let (stmt, next_i) = parse_one_awk_stmt(toks, idx, depth + 1)?;
        Ok((vec![stmt], next_i))
    } else {
        Err("awk: expected statement or block".into())
    }
}

fn parse_awk_simple(toks: &[AwkTok]) -> Result<AwkStmt, String> {
    if toks.is_empty() {
        return Ok(AwkStmt::Noop);
    }
    match &toks[0] {
        AwkTok::Ident(id) if id == "break" => {
            if toks.len() > 1 {
                return Err("awk: unexpected tokens after break".into());
            }
            Ok(AwkStmt::Break)
        }
        AwkTok::Ident(id) if id == "continue" => {
            if toks.len() > 1 {
                return Err("awk: unexpected tokens after continue".into());
            }
            Ok(AwkStmt::Continue)
        }
        AwkTok::Ident(id) if id == "next" => {
            if toks.len() > 1 {
                return Err("awk: unexpected tokens after next".into());
            }
            Ok(AwkStmt::Next)
        }
        AwkTok::Ident(id) if id == "delete" => {
            let Some(AwkTok::Ident(arr)) = toks.get(1) else {
                return Err("awk: delete requires an array or element".into());
            };
            let keys_opt = if matches!(toks.get(2), Some(AwkTok::Sym(s)) if s == "[") {
                let end = matching_close(toks, 2, "[", "]").ok_or("awk: unmatched '[' in delete")?;
                if end + 1 != toks.len() {
                    return Err("awk: unexpected tokens after delete target".into());
                }
                let key_groups = split_top_commas(&toks[3..end])?;
                if key_groups.is_empty() || key_groups.iter().any(|g| g.is_empty()) {
                    return Err("awk: empty subscript in delete".into());
                }
                let mut key_exprs = Vec::with_capacity(key_groups.len());
                for g in key_groups {
                    key_exprs.push(parse_awk_expr(&g)?);
                }
                Some(key_exprs)
            } else {
                if toks.len() > 2 {
                    return Err("awk: unexpected tokens after delete array".into());
                }
                None
            };
            Ok(AwkStmt::Delete {
                arr: arr.clone(),
                keys: keys_opt,
            })
        }
        AwkTok::Ident(id) if id == "exit" => {
            let expr = if toks.len() > 1 {
                Some(parse_awk_expr(&toks[1..])?)
            } else {
                None
            };
            Ok(AwkStmt::Exit(expr))
        }
        AwkTok::Ident(id) if id == "print" => parse_awk_output_stmt(&toks[1..], false),
        AwkTok::Ident(id) if id == "printf" => parse_awk_output_stmt(&toks[1..], true),
        _ => Ok(AwkStmt::ExprStmt(parse_awk_expr(toks)?)),
    }
}

/// A `print` / `printf` argument list split from its output redirection.
type AwkOutputParts<'a> = (&'a [AwkTok], Option<(bool, &'a [AwkTok])>);

/// Splits the tokens after `print` / `printf` at the first top-level `>` or `>>`. A `>`
/// nested inside `(...)` or `[...]` is left alone, so `print (a > b)` stays a comparison
/// while `print a > "file"` redirects. The `bool` is true for `>>` (append).
fn split_awk_output_redirect(toks: &[AwkTok]) -> Result<AwkOutputParts<'_>, String> {
    let mut paren = 0i32;
    let mut brack = 0i32;
    for (i, tok) in toks.iter().enumerate() {
        let AwkTok::Sym(s) = tok else { continue };
        match s.as_str() {
            "(" => paren += 1,
            ")" => paren -= 1,
            "[" => brack += 1,
            "]" => brack -= 1,
            ">" | ">>" if paren == 0 && brack == 0 => {
                let target = &toks[i + 1..];
                if target.is_empty() {
                    return Err(format!("awk: expected a file expression after '{s}'"));
                }
                return Ok((&toks[..i], Some((s == ">>", target))));
            }
            _ => {}
        }
    }
    Ok((toks, None))
}

fn parse_awk_output_stmt(toks: &[AwkTok], is_printf: bool) -> Result<AwkStmt, String> {
    let (arg_toks, redirect_toks) = split_awk_output_redirect(toks)?;
    let redirect = match redirect_toks {
        Some((append, target_toks)) => {
            if split_awk_output_redirect(target_toks)?.1.is_some() {
                return Err(
                    "awk: more than one output redirection in a statement (parenthesize a '>' comparison)"
                        .into(),
                );
            }
            Some(Box::new(AwkRedirect {
                append,
                target: parse_awk_expr(target_toks)?,
            }))
        }
        None => None,
    };
    let inner = if matches!(arg_toks.first(), Some(AwkTok::Sym(s)) if s == "(")
        && matching_close(arg_toks, 0, "(", ")") == Some(arg_toks.len() - 1)
    {
        &arg_toks[1..arg_toks.len() - 1]
    } else {
        arg_toks
    };
    let mut exprs = Vec::new();
    if !inner.is_empty() {
        for g in split_top_commas(inner)? {
            exprs.push(parse_awk_expr(&g)?);
        }
    }
    if !is_printf {
        return Ok(AwkStmt::Print(exprs, redirect));
    }
    if exprs.is_empty() {
        return Err("awk: printf requires a format string".into());
    }
    Ok(AwkStmt::Printf(exprs, redirect))
}

pub(crate) const AWK_SPECS: &[FlagSpec] = &[
    FlagSpec::str("field_sep", Some('F'), Some("field-separator")),
    FlagSpec::str("var", Some('v'), Some("assign")),
    FlagSpec::str("progfile", Some('f'), Some("file")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

// ----------------------------------------------------------------------------
// Which programs the built-in awk may run
//
// The built-in runs a program only when every construct in it is one it is known to evaluate the
// way gawk does. Everything else goes to the real awk before anything is read or written.
// ----------------------------------------------------------------------------

/// Variables gawk gives a meaning to. A program naming one the built-in does not provide is not
/// run natively.
const AWK_SPECIAL_NAMES: &[&str] = &[
    "ARGC",
    "ARGV",
    "ARGIND",
    "BINMODE",
    "CONVFMT",
    "ENVIRON",
    "ERRNO",
    "FIELDWIDTHS",
    "FPAT",
    "FUNCTAB",
    "IGNORECASE",
    "LINT",
    "OFMT",
    "PREC",
    "PROCINFO",
    "ROUNDMODE",
    "RT",
    "SYMTAB",
    "TEXTDOMAIN",
];
/// Special names the built-in provides, but only to be read.
const AWK_READ_ONLY_NAMES: &[&str] = &["NR", "FNR", "RSTART", "RLENGTH", "FILENAME"];
/// Keywords the built-in does not parse.
const AWK_UNSUPPORTED_WORDS: &[&str] = &[
    "function",
    "func",
    "getline",
    "do",
    "switch",
    "case",
    "default",
    "nextfile",
    "return",
    "BEGINFILE",
    "ENDFILE",
];
/// Every gawk function name. A program may not use one as a variable.
const AWK_FUNCTION_NAMES: &[&str] = &[
    "and",
    "asort",
    "asorti",
    "atan2",
    "bindtextdomain",
    "close",
    "compl",
    "cos",
    "dcgettext",
    "dcngettext",
    "exp",
    "fflush",
    "gensub",
    "gsub",
    "index",
    "int",
    "isarray",
    "length",
    "log",
    "lshift",
    "match",
    "mktime",
    "or",
    "patsplit",
    "rand",
    "rshift",
    "sin",
    "split",
    "sprintf",
    "sqrt",
    "srand",
    "strftime",
    "strtonum",
    "sub",
    "substr",
    "system",
    "systime",
    "tolower",
    "toupper",
    "typeof",
    "xor",
];

/// Whether the regex means the same to the built-in. `longest` is for uses where the matched text
/// matters, not only whether there is a match.
fn awk_regex_is_exact(pat: &str, longest: bool) -> Result<(), String> {
    if !awk_regex_escapes_are_exact(pat) {
        return Err(format!("regex /{pat}/"));
    }
    crate::shell::sed_pattern_is_exact(pat, true, longest).map_err(|_| format!("regex /{pat}/"))?;
    RegexMatcherBuilder::new()
        .build(pat)
        .map(|_| ())
        .map_err(|_| format!("regex /{pat}/"))
}

/// Rejects what a Rust regex reads differently from gawk: `(?`, escapes such as `\b` (a
/// backspace to gawk) or `[\d]`, and nested classes or set operators inside `[...]`.
fn awk_regex_escapes_are_exact(pat: &str) -> bool {
    if pat.contains("(?") {
        return false;
    }
    let mut chars = pat.chars().peekable();
    let mut in_class = false;
    let mut class_start = false;
    while let Some(c) = chars.next() {
        let first = std::mem::take(&mut class_start);
        match c {
            '\\' => {
                let Some(next) = chars.next() else {
                    return false;
                };
                let safe = next.is_ascii_punctuation()
                    || matches!(next, 'n' | 't')
                    || (!in_class && matches!(next, 'w' | 'W' | 's' | 'S' | 'f' | 'v'));
                if !safe || (in_class && matches!(next, '<' | '>')) {
                    return false;
                }
            }
            '[' if !in_class => {
                in_class = true;
                chars.next_if_eq(&'^');
                class_start = true;
            }
            '[' if chars.peek() == Some(&':') => {
                // `[:name:]`
                for inner in chars.by_ref() {
                    if inner == ']' {
                        break;
                    }
                }
            }
            '[' => return false,
            ']' if in_class && !first => in_class = false,
            '&' | '-' | '~' if in_class && chars.peek() == Some(&c) => return false,
            _ => {}
        }
    }
    true
}

/// The conversion letters of a `printf` format, one per argument it consumes (`*` for a width,
/// `.` for a precision), or `None` when it uses something the built-in formats differently.
fn awk_format_conversions(fmt: &str) -> Option<Vec<char>> {
    let mut out = Vec::new();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            continue;
        }
        if chars.next_if_eq(&'%').is_some() {
            continue;
        }
        // The other two flags, ` ` and `#`, are rare and have many special cases.
        while chars.next_if(|c| "-+0".contains(*c)).is_some() {}
        for (part, max) in [MAX_AWK_WIDTH, MAX_FMT_WIDTH].into_iter().enumerate() {
            if part == 1 && chars.next_if_eq(&'.').is_none() {
                break;
            }
            if chars.next_if_eq(&'*').is_some() {
                out.push(['*', '.'][part]);
            } else {
                let mut size = 0;
                while let Some(digit) = chars.next_if(char::is_ascii_digit) {
                    size = (size * 10 + digit as usize - '0' as usize).min(max + 1);
                }
                if size > max {
                    return None;
                }
            }
        }
        let conversion = chars.next()?;
        if !"diouxXcsfFeE".contains(conversion) || conversion == 'u' {
            return None;
        }
        out.push(conversion);
    }
    Some(out)
}

/// Whether escapes write bytes that are not UTF-8, such as `"\377"`. Where strings begin and
/// end does not matter: a quote in a regex or a comment would be taken for one.
fn awk_has_partial_character(src: &str) -> bool {
    let mut bytes = Vec::new();
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            continue;
        }
        match chars.next() {
            Some(d @ '0'..='7') => {
                bytes.push(decode_octal_byte(d, &mut chars, false) as u8);
            }
            Some('x') => bytes.extend(decode_printf_hex(&mut chars, 2).map(|v| v as u8)),
            // Any other escape stands for a character of its own.
            _ => bytes.push(b' '),
        }
    }
    std::str::from_utf8(&bytes).is_err()
}

/// Number constants gawk reads differently: hex, leading-zero octal, and a number run together
/// with a name.
fn awk_has_unusual_number(src: &str) -> bool {
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'0'..=b'9' if i == 0 || !(is_awk_word(bytes[i - 1]) || bytes[i - 1] == b'.') => {
                if bytes[i] == b'0' && bytes.get(i + 1).is_some_and(|c| c.is_ascii_digit()) {
                    return true;
                }
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                if matches!(bytes.get(i), Some(b'e' | b'E'))
                    && bytes
                        .get(i + 1)
                        .is_some_and(|c| c.is_ascii_digit() || matches!(c, b'+' | b'-'))
                {
                    i += 2;
                    while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                        i += 1;
                    }
                }
                if bytes.get(i).is_some_and(|&c| is_awk_word(c)) {
                    return true;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn is_awk_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[derive(Default)]
struct AwkGate<'a> {
    real_awk: bool,
    scalars: std::collections::HashSet<&'a str>,
    arrays: std::collections::HashSet<&'a str>,
}

impl<'a> AwkGate<'a> {
    fn block(&mut self, stmts: &'a [AwkStmt], main: bool) -> Result<(), String> {
        stmts.iter().try_for_each(|s| self.stmt(s, main))
    }

    fn stmt(&mut self, stmt: &'a AwkStmt, main: bool) -> Result<(), String> {
        match stmt {
            AwkStmt::Print(args, redirect) => {
                self.exprs(args)?;
                redirect.iter().try_for_each(|r| self.expr(&r.target))
            }
            AwkStmt::Printf(args, redirect) => {
                self.format(args)?;
                redirect.iter().try_for_each(|r| self.expr(&r.target))
            }
            AwkStmt::Delete { arr, keys } => {
                self.arrays.insert(arr);
                keys.iter().try_for_each(|k| self.exprs(k))
            }
            AwkStmt::If {
                cond,
                then_b,
                else_b,
            } => {
                self.expr(cond)?;
                self.block(then_b, main)?;
                self.block(else_b, main)
            }
            // `AwkStmt::ForIn` is judged by the caller: only its order can differ.
            AwkStmt::ForIn { var, arr, body } => {
                self.scalars.insert(var);
                self.arrays.insert(arr);
                self.block(body, main)
            }
            AwkStmt::ForC {
                init,
                cond,
                step,
                body,
            } => {
                for s in init.iter().chain(step) {
                    self.stmt(s, main)?;
                }
                cond.iter().try_for_each(|c| self.expr(c))?;
                self.block(body, main)
            }
            AwkStmt::While { cond, body } => {
                self.expr(cond)?;
                self.block(body, main)
            }
            AwkStmt::Next if !main => Err("`next` in BEGIN or END".into()),
            AwkStmt::Exit(code) => code.iter().try_for_each(|c| self.expr(c)),
            AwkStmt::ExprStmt(e) => self.expr(e),
            AwkStmt::Break | AwkStmt::Continue | AwkStmt::Next | AwkStmt::Noop => Ok(()),
        }
    }

    fn exprs(&mut self, exprs: &'a [AwkExpr]) -> Result<(), String> {
        exprs.iter().try_for_each(|e| self.expr(e))
    }

    fn format(&mut self, args: &'a [AwkExpr]) -> Result<(), String> {
        let Some(AwkExpr::Str(fmt)) = args.first() else {
            return Err("a printf format that is not a string constant".into());
        };
        let wanted = awk_format_conversions(fmt).ok_or("this printf format")?;
        if wanted.len() > args.len() - 1 {
            return Err("a printf with too few arguments".into());
        }
        self.exprs(&args[1..])
    }

    /// A regex operand: a `/constant/` or a string constant.
    fn pattern(&mut self, expr: &AwkExpr, longest: bool) -> Result<(), String> {
        match expr {
            AwkExpr::Regex(p) | AwkExpr::Str(p) => awk_regex_is_exact(p, longest),
            _ => Err("a regex computed at run time".into()),
        }
    }

    fn lvalue(
        &mut self,
        target: &'a AwkLValue,
        assigned: Option<&'a AwkExpr>,
    ) -> Result<(), String> {
        match target {
            AwkLValue::Var(name) => {
                if AWK_READ_ONLY_NAMES.contains(&name.as_str()) {
                    return Err(format!("assigning {name}"));
                }
                let constant = match assigned {
                    Some(AwkExpr::Str(value)) => Some(value.as_str()),
                    _ => None,
                };
                match (name.as_str(), constant) {
                    ("FS", Some(fs)) if !fs.is_empty() => {
                        if fs.chars().count() > 1 {
                            awk_regex_is_exact(fs, true)?;
                        }
                    }
                    ("RS", Some(rs)) if rs.chars().count() == 1 && rs != "\r" => {}
                    ("FS" | "RS", _) => return Err(format!("this {name}")),
                    _ => {}
                }
                self.scalars.insert(name);
                Ok(())
            }
            AwkLValue::Field(index) => self.expr(index),
            AwkLValue::ArrElem { arr, keys } => {
                self.arrays.insert(arr);
                self.exprs(keys)
            }
        }
    }

    fn expr(&mut self, expr: &'a AwkExpr) -> Result<(), String> {
        match expr {
            AwkExpr::Num(_) | AwkExpr::Str(_) => Ok(()),
            AwkExpr::Regex(p) => awk_regex_is_exact(p, false),
            AwkExpr::Var(name) => {
                self.scalars.insert(name);
                Ok(())
            }
            AwkExpr::Field(inner) | AwkExpr::Unary { expr: inner, .. } => self.expr(inner),
            AwkExpr::Index { arr, keys } | AwkExpr::In { keys, arr } => {
                self.arrays.insert(arr);
                self.exprs(keys)
            }
            AwkExpr::PreInc { target, .. } | AwkExpr::PostInc { target, .. } => {
                self.lvalue(target, None)
            }
            AwkExpr::BinOp { op, lhs, rhs } => {
                self.expr(lhs)?;
                if matches!(op, AwkBinOp::Match | AwkBinOp::NotMatch) {
                    self.pattern(rhs, false)
                } else {
                    self.expr(rhs)
                }
            }
            AwkExpr::Ternary {
                cond,
                then_e,
                else_e,
            } => {
                self.expr(cond)?;
                self.expr(then_e)?;
                self.expr(else_e)
            }
            AwkExpr::Assign { target, op, rhs } => {
                let constant = (*op == AwkAssignOp::Assign).then_some(rhs.as_ref());
                self.lvalue(target, constant)?;
                self.expr(rhs)
            }
            AwkExpr::Call { name, args } => self.call(name, args),
            AwkExpr::Getline(gl) => {
                if self.real_awk {
                    return Err("getline".into());
                }
                if let Some(target) = &gl.target {
                    self.lvalue(target, None)?;
                }
                gl.file.iter().try_for_each(|f| self.expr(f))
            }
        }
    }

    fn call(&mut self, name: &str, args: &'a [AwkExpr]) -> Result<(), String> {
        let arity = |min: usize, max: usize| {
            if (min..=max).contains(&args.len()) {
                Ok(())
            } else {
                Err(format!("{name} with {} arguments", args.len()))
            }
        };
        match name {
            "length" => {
                arity(0, 1)?;
                match args.first() {
                    // An array or a scalar: the other uses of the name decide.
                    Some(AwkExpr::Var(_)) | None => Ok(()),
                    Some(other) => self.expr(other),
                }
            }
            "tolower" | "toupper" | "int" | "sqrt" | "exp" | "log" | "sin" | "cos" => {
                arity(1, 1)?;
                self.exprs(args)
            }
            "atan2" => {
                arity(2, 2)?;
                self.exprs(args)
            }
            "sprintf" => {
                arity(1, 64)?;
                self.format(args)
            }
            "substr" => {
                arity(2, 3)?;
                self.exprs(args)
            }
            "index" => {
                arity(2, 2)?;
                self.exprs(args)
            }
            "match" => {
                arity(2, 2)?;
                self.expr(&args[0])?;
                self.pattern(&args[1], true)
            }
            "split" => {
                arity(2, 3)?;
                self.expr(&args[0])?;
                let AwkExpr::Var(array) = &args[1] else {
                    return Err("this split target".into());
                };
                self.arrays.insert(array);
                match args.get(2) {
                    None => Ok(()),
                    Some(AwkExpr::Str(s)) if s.chars().count() == 1 => Ok(()),
                    Some(AwkExpr::Str(s)) if s.is_empty() => Err("split into characters".into()),
                    Some(pattern) => self.pattern(pattern, true),
                }
            }
            "sub" | "gsub" => {
                arity(2, 3)?;
                self.pattern(&args[0], true)?;
                // gawk's backslash rules in a replacement go beyond `\&`.
                match &args[1] {
                    AwkExpr::Str(r) if !r.replace("\\&", "").contains('\\') => {}
                    _ => return Err("this replacement".into()),
                }
                match args.get(2) {
                    None => Ok(()),
                    Some(AwkExpr::Var(v)) => {
                        self.scalars.insert(v);
                        Ok(())
                    }
                    Some(t @ (AwkExpr::Field(_) | AwkExpr::Index { .. })) => self.expr(t),
                    Some(_) => Err("this sub target".into()),
                }
            }
            "close" | "fflush" if !self.real_awk => self.exprs(args),
            _ => Err(format!("the function {name}")),
        }
    }
}

/// `Ok` when the built-in runs `src` as gawk would. `real_awk` is false when there is nothing to
/// hand over to; the built-in's long-standing `getline`, `close`, `fflush` and sorted
/// `for (k in a)` stay usable then.
fn awk_check_program(src: &str, real_awk: bool) -> Result<(), String> {
    if awk_has_unusual_number(src) {
        return Err("this number constant".into());
    }
    if awk_has_partial_character(src) {
        return Err("a string with a byte that is no character".into());
    }
    let tokens = tokenize_awk(src)?;
    for (i, token) in tokens.iter().enumerate() {
        match token {
            AwkTok::Ident(name) => {
                let name = name.as_str();
                if AWK_SPECIAL_NAMES.contains(&name)
                    || (AWK_UNSUPPORTED_WORDS.contains(&name) && (real_awk || name != "getline"))
                {
                    return Err(name.to_string());
                }
                if name != "length"
                    && AWK_FUNCTION_NAMES.contains(&name)
                    && !matches!(tokens.get(i + 1), Some(AwkTok::Sym(s)) if s == "(")
                {
                    return Err(format!("{name} without parentheses"));
                }
                if real_awk
                    && name == "for"
                    && matches!(tokens.get(i + 3), Some(AwkTok::Ident(k)) if k == "in")
                {
                    return Err("for (key in array), whose order is gawk's own".into());
                }
            }
            AwkTok::Regex(pattern) => awk_regex_is_exact(pattern, false)?,
            _ => {}
        }
    }
    let rules = parse_awk_program(src)?;
    let mut gate = AwkGate {
        real_awk,
        ..Default::default()
    };
    for rule in &rules {
        match &rule.pat {
            AwkPat::Expr(e) => gate.expr(e)?,
            AwkPat::Range(from, to) => {
                gate.expr(from)?;
                gate.expr(to)?;
            }
            AwkPat::Always | AwkPat::Begin | AwkPat::End | AwkPat::Regex(_) => {}
        }
        gate.block(&rule.body, !matches!(rule.pat, AwkPat::Begin | AwkPat::End))?;
    }
    // gawk refuses a name used both ways.
    match gate.scalars.intersection(&gate.arrays).next() {
        Some(name) => Err(format!("{name} used as both a scalar and an array")),
        None => Ok(()),
    }
}

/// The checks that concern the command line rather than the program.
fn awk_check_operands(
    field_sep: Option<&str>,
    assignments: &[&str],
    operands: &[String],
) -> Result<(), String> {
    if let Some(fs) = field_sep {
        // gawk reads `-Ft` as a tab.
        if fs.is_empty() || fs == "t" {
            return Err(format!("-F '{fs}'"));
        }
        if fs.chars().count() > 1 {
            awk_regex_is_exact(&unescape_awk_string(fs), true)?;
        }
    }
    let is_name = |name: &str| {
        name.bytes().all(is_awk_word) && name.bytes().next().is_some_and(|b| !b.is_ascii_digit())
    };
    for assignment in assignments {
        let Some((name, value)) = assignment.split_once('=') else {
            return Err(format!("-v {assignment}"));
        };
        let value = unescape_awk_string(value);
        let exact = match name {
            "FS" => {
                !value.is_empty() && field_sep.is_none() && awk_regex_is_exact(&value, true).is_ok()
            }
            "RS" => value.chars().count() == 1 && value != "\r",
            "NF" | "SUBSEP" => false,
            _ => {
                is_name(name)
                    && !AWK_SPECIAL_NAMES.contains(&name)
                    && !AWK_READ_ONLY_NAMES.contains(&name)
                    && !AWK_FUNCTION_NAMES.contains(&name)
            }
        };
        if !exact {
            return Err(format!("-v {name}"));
        }
    }
    // A `name=value` operand assigns a variable when the input reaches it.
    if operands
        .iter()
        .any(|o| o.split_once('=').is_some_and(|(name, _)| is_name(name)))
    {
        return Err("a var=value operand".into());
    }
    Ok(())
}

/// How an awk command uses its input.
pub(crate) struct AwkInput {
    pub reads: bool,
    pub stops_early: bool,
}

/// Also answers for programs that only the real awk runs.
pub(crate) fn awk_input(args: &[String]) -> AwkInput {
    let options = ParseOptions {
        stop_at_first_positional: true,
        ..Default::default()
    };
    let mentions = |words: &[&str]| args.iter().any(|a| words.iter().any(|w| a.contains(w)));
    let unknown = || AwkInput {
        reads: true,
        stops_early: mentions(&["exit", "getline"]),
    };
    let Ok(parsed) = PosixArgParser::parse("awk", AWK_SPECS, args, options) else {
        return unknown();
    };
    let nothing = AwkInput {
        reads: false,
        stops_early: false,
    };
    if parsed.has("help") {
        return nothing;
    }
    let has_program_file = !parsed.strs("progfile").is_empty();
    let positionals = parsed.into_positionals();
    let skipped = usize::from(!has_program_file);
    let operands = positionals.get(skipped..).unwrap_or_default();
    // `name=value` sets a variable. Without a file name awk reads its input.
    let is_file = |operand: &&String| {
        let name = operand.split_once('=').map(|(name, _)| name);
        let assigns = name.is_some_and(|name| {
            name.bytes().all(is_awk_word)
                && name.bytes().next().is_some_and(|b| !b.is_ascii_digit())
        });
        !assigns && !operand.is_empty()
    };
    let mut files = operands.iter().filter(is_file).peekable();
    let has_files = files.peek().is_some();
    if has_files && !files.any(|f| f == "-" || f == "/dev/stdin") {
        return nothing;
    }
    if has_program_file {
        return unknown();
    }
    let Some(tokens) = positionals.first().and_then(|p| awk_tokens(p, true).ok()) else {
        return unknown();
    };
    awk_program_input(&tokens)
}

/// Rules other than `BEGIN` read the whole input, unless they `exit`.
fn awk_program_input(tokens: &[AwkTok]) -> AwkInput {
    let is_sym = |at: usize, sym: &str| matches!(tokens.get(at), Some(AwkTok::Sym(s)) if s == sym);
    // `getline < "file"` and `"command" | getline` leave the input alone.
    let reads_record = |at: usize| {
        let mut next = at + 1;
        if is_sym(next, "$") {
            next += 1;
        }
        if matches!(tokens.get(next), Some(AwkTok::Ident(_) | AwkTok::Num(_))) {
            next += 1;
        }
        if is_sym(next, "[") {
            next += tokens[next..]
                .iter()
                .take_while(|t| !matches!(t, AwkTok::Sym(s) if s == "]"))
                .count()
                + 1;
        }
        let from_input =
            matches!(tokens.get(next + 1), Some(AwkTok::Str(s)) if s == "-" || s == "/dev/stdin");
        !(at > 0 && is_sym(at - 1, "|")) && (!is_sym(next, "<") || from_input)
    };
    let mut depth = 0usize;
    // The word that the current rule starts with.
    let mut rule: Option<&str> = None;
    let (mut has_main, mut takes_record, mut exits) = (false, false, false);
    for (at, token) in tokens.iter().enumerate() {
        match token {
            AwkTok::Newline => {}
            AwkTok::Sym(s) if s == ";" => {}
            AwkTok::Sym(s) if s == "}" => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    rule = None;
                }
            }
            _ => {
                let start = match token {
                    AwkTok::Ident(name) => name.as_str(),
                    _ => "",
                };
                if rule.is_none() {
                    rule = Some(start);
                    has_main |= !matches!(start, "BEGIN" | "function" | "func");
                }
                match token {
                    AwkTok::Sym(s) if s == "{" => depth += 1,
                    AwkTok::Ident(name) if name == "exit" => exits |= rule != Some("END"),
                    AwkTok::Ident(name) if name == "getline" => takes_record |= reads_record(at),
                    // The command that it starts gets the input.
                    AwkTok::Ident(name) if name == "system" => takes_record = true,
                    _ => {}
                }
            }
        }
    }
    AwkInput {
        reads: has_main || takes_record,
        stops_early: if has_main { exits } else { takes_record },
    }
}

/// Why these `awk` arguments need the real awk, if they do.
pub(crate) fn awk_needs_real(args: &[String]) -> Option<String> {
    let options = ParseOptions {
        stop_at_first_positional: true,
        ..Default::default()
    };
    let parsed = match PosixArgParser::parse("awk", AWK_SPECS, args, options) {
        Ok(parsed) => parsed,
        Err(e) => return Some(e),
    };
    if parsed.has("help") {
        return None;
    }
    let reason = |what: String| Some(format!("awk: the built-in does not run {what}"));
    let program_files = parsed.strs("progfile");
    if !program_files
        .iter()
        .all(|f| crate::shell::fence::is_null_device(f))
    {
        return reason("a program file".into());
    }
    if !program_files.is_empty() {
        return None;
    }
    let field_sep = parsed.last_str("field_sep").map(str::to_string);
    let assignments: Vec<String> = parsed.strs("var").into_iter().map(str::to_string).collect();
    let positionals = parsed.into_positionals();
    let (program, operands) = positionals.split_first()?;
    let assignments: Vec<&str> = assignments.iter().map(String::as_str).collect();
    awk_check_operands(field_sep.as_deref(), &assignments, operands)
        .and_then(|()| awk_check_program(program, true))
        .err()
        .and_then(reason)
}

/// gawk's `%.6g`, which is how it turns a non-integer into text.
fn awk_general(v: f64) -> String {
    let scientific = format!("{v:.5e}");
    let Some((mantissa, exponent)) = scientific.split_once('e') else {
        return scientific;
    };
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let trim = |s: String| {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s
        }
    };
    if !(-4..6).contains(&exponent) {
        let sign = if exponent < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", trim(mantissa.to_string()), exponent.abs())
    } else {
        trim(format!("{v:.*}", (5 - exponent) as usize))
    }
}

/// `printf` / `sprintf`: numbers are formatted from their full value, not from their text.
fn awk_format(fmt: &str, values: &[AwkVal]) -> Result<String, String> {
    let conversions = awk_format_conversions(fmt).unwrap_or_default();
    // Conversions rewritten to `%s` because the text is already decided.
    let mut as_text = vec![false; conversions.len()];
    let mut args: Vec<String> = Vec::with_capacity(values.len());
    for (i, value) in values.iter().enumerate() {
        let conversion = conversions.get(i).copied();
        args.push(match conversion {
            Some('s') | None => value.to_awk_str().into_owned(),
            Some('c') => {
                as_text[i] = true;
                match value {
                    AwkVal::Num(n) | AwkVal::NumStr(_, n) => char::from_u32(*n as u32)
                        .map(String::from)
                        .unwrap_or_default(),
                    other => other
                        .to_awk_str()
                        .chars()
                        .next()
                        .unwrap_or('\0')
                        .to_string(),
                }
            }
            Some(part @ ('*' | '.')) => {
                let size = value.as_num() as i32;
                let max = if part == '.' { MAX_FMT_WIDTH } else { MAX_AWK_WIDTH };
                if size.unsigned_abs() as usize > max {
                    return Err(format!(
                        "awk: printf: the width or precision {size} is over fastsh's limit of {max}"
                    ));
                }
                size.to_string()
            }
            Some(c) => {
                let n = value.as_num();
                let integer = !matches!(c, 'f' | 'F' | 'e' | 'E');
                if !n.is_finite() || (integer && n.abs() >= i64::MAX as f64) {
                    as_text[i] = true;
                    fmt_awk_num(n.trunc())
                } else if integer {
                    format!("{}", norm_zero(n.trunc()))
                } else {
                    format!("{n}")
                }
            }
        });
    }
    if !as_text.contains(&true) {
        return Ok(format_awk_printf(fmt, &args));
    }
    let mut rewritten = String::with_capacity(fmt.len());
    let mut chars = fmt.chars().peekable();
    let mut index = 0;
    let mut unused = Vec::new();
    while let Some(c) = chars.next() {
        rewritten.push(c);
        if c != '%' {
            continue;
        }
        if chars.next_if_eq(&'%').is_some() {
            rewritten.push('%');
            continue;
        }
        let mut spec = String::new();
        for next in chars.by_ref() {
            if next == '*' {
                index += 1;
            }
            if !next.is_ascii_alphabetic() {
                spec.push(next);
                continue;
            }
            if as_text.get(index).copied().unwrap_or(false) {
                // A precision would cut the text short.
                let precision = spec.split_off(spec.find('.').unwrap_or(spec.len()));
                if precision.contains('*') {
                    unused.push(index - 1);
                }
                spec.push('s');
            } else {
                spec.push(next);
            }
            index += 1;
            break;
        }
        rewritten.push_str(&spec);
    }
    let mut position = 0..;
    args.retain(|_| !position.next().is_some_and(|i| unused.contains(&i)));
    Ok(format_awk_printf(&rewritten, &args))
}

pub(crate) fn run_awk_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse(
        "awk",
        AWK_SPECS,
        args,
        ParseOptions {
            stop_at_first_positional: true,
            ..Default::default()
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 2;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "awk",
            "[OPTIONS] 'PROGRAM' [FILE...]\n       awk [OPTIONS] -f PROGFILE [FILE...]",
            "Pattern scanning and text processing language.",
            AWK_SPECS,
        );
        pipe_bytes(stdout, stderr, usage.as_bytes(), b"");
        return 0;
    }

    let mut vm = AwkVm {
        fs: " ".to_string(),
        ofs: " ".to_string(),
        stats: Some(ctx.stats.clone()),
        io: AwkIo {
            ctx: Some(ctx.clone()),
            cwd: cwd.to_path_buf(),
            stdin: Some(stdin),
            stdout: Some(stdout.clone()),
            stderr: Some(stderr.clone()),
            ..Default::default()
        },
        ..Default::default()
    };

    if let Some(sep) = parsed.last_str("field_sep") {
        let unesc = unescape_awk_string(sep);
        vm.fs = unesc.clone();
        vm.vars.insert("FS".to_string(), AwkVal::Str(unesc));
    }
    for v in parsed.strs("var") {
        let Some((k, raw_val)) = v.split_once('=') else {
            let _ = stderr.write_line(&format!("awk: invalid -v assignment '{v}' (expected var=value)"));
            return 2;
        };
        if k.is_empty() {
            let _ = stderr.write_line(&format!("awk: invalid -v assignment '{v}' (empty variable name)"));
            return 2;
        }
        let unesc = unescape_awk_string(raw_val);
        vm.set_var(k.to_string(), AwkVal::from_input(unesc));
    }

    let progfiles: Vec<String> = parsed.strs("progfile").into_iter().map(str::to_string).collect();
    let vm_field_sep = parsed.last_str("field_sep").map(str::to_string);
    let assignment_args: Vec<String> = parsed.strs("var").into_iter().map(str::to_string).collect();
    let assignments: Vec<&str> = assignment_args.iter().map(String::as_str).collect();
    let pos = parsed.into_positionals();
    let (prog_src, files): (String, Vec<String>) = if !progfiles.is_empty() {
        let mut combined = String::new();
        for pf in progfiles {
            let bytes = if crate::shell::fence::is_null_device(&pf) {
                Arc::new(Vec::new())
            } else {
                let full = match ctx.resolve_path(cwd, &pf, PathAccess::Read) {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
                        return 1;
                    }
                };
                match workspace_cache::global().read_file_verified(&full) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = stderr.write_line(&format!("awk: {pf}: {e}"));
                        return 2;
                    }
                }
            };
            let dec_pf =
                crate::encoding::decode_bytes_smart(&bytes, ctx.fallback_preference(), true);
            ctx.record_lossy_replacements(dec_pf.invalid_sequences);
            let clean = dec_pf.text.strip_prefix('\u{feff}').unwrap_or(&dec_pf.text);
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(clean);
        }
        (combined, pos)
    } else {
        let Some(first) = pos.first() else {
            let _ = stderr.write_line("awk: missing program");
            return 1;
        };
        (first.clone(), pos[1..].to_vec())
    };

    // The real awk takes anything else first; here there is none, or it was refused.
    let field_sep = vm_field_sep.as_deref();
    if let Err(what) = awk_check_operands(field_sep, &assignments, &files)
        .and_then(|()| awk_check_program(&prog_src, false))
    {
        if parse_awk_program(&prog_src).is_ok() {
            let _ = stderr.write_line(&format!(
                "awk: the built-in does not run {what}, and no other awk is available here"
            ));
            return 2;
        }
    }

    let rules = match parse_awk_program(&prog_src) {
        Ok(r) => r,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 2;
        }
    };

    // awk passes over an empty name.
    vm.io.main_files = files.into_iter().filter(|f| !f.is_empty()).collect();
    if vm.io.main_files.is_empty() {
        vm.io.main_files.push_back("-".to_string());
    }

    let outcome = awk_run_rules(&mut vm, &rules);
    // Redirect writers are flushed and closed on every way out, error exits included.
    let close_err = vm.close_all_streams();
    if !vm.err_out.is_empty() {
        let _ = stderr.write_all(vm.err_out.as_bytes());
    }
    let pending_exit = match outcome {
        Ok(pending_exit) => pending_exit,
        Err(fatal) => {
            pipe_bytes(stdout, stderr, vm.out.as_bytes(), b"");
            // The next command had enough, or the time was up, which is reported elsewhere.
            if vm.aborted() {
                return 124;
            }
            let _ = stderr.write_line(&fatal.msg);
            return fatal.code;
        }
    };

    pipe_bytes(stdout, stderr, vm.out.as_bytes(), b"");
    if vm.aborted() {
        return 124;
    }
    let explicit_exit = vm.exit_code.or(pending_exit);
    // An input failure that a `getline` swallowed (it only returned -1) and a failed final
    // write still fail the run, unless the program chose its own exit status.
    let deferred = match (vm.io.main_err.take(), close_err) {
        (Some(fatal), _) => Some((fatal.msg, fatal.code)),
        (None, Some(msg)) => Some((msg, 2)),
        (None, None) => None,
    };
    match deferred {
        Some((msg, code)) => {
            let _ = stderr.write_line(&msg);
            explicit_exit.unwrap_or(code)
        }
        None => explicit_exit.unwrap_or(0),
    }
}

/// Evaluates one main-rule pattern against the current record.
fn awk_rule_matches(vm: &mut AwkVm, pat: &AwkPat, range_active: &mut bool) -> Result<bool, String> {
    Ok(match pat {
        AwkPat::Always => true,
        AwkPat::Begin | AwkPat::End => false,
        // Matched against the live `$0`: an earlier rule or a `getline` may have replaced it.
        AwkPat::Regex(rm) => rm.is_match(vm.field_str(0).as_bytes()).unwrap_or(false),
        AwkPat::Expr(expr) => vm.eval_expr(expr, 0)?.is_truthy(),
        AwkPat::Range(start_e, end_e) => {
            if *range_active {
                if vm.eval_expr(end_e, 0)?.is_truthy() {
                    *range_active = false;
                }
                true
            } else if vm.eval_expr(start_e, 0)?.is_truthy() {
                *range_active = !vm.eval_expr(end_e, 0)?.is_truthy();
                true
            } else {
                false
            }
        }
    })
}

/// Runs `BEGIN` rules, the main-input rule loop, then `END` rules. Returns the exit status
/// requested by an `exit` before `END` (if any); `vm.exit_code` holds one requested in `END`.
fn awk_run_rules(vm: &mut AwkVm, rules: &[AwkRule]) -> Result<Option<i32>, AwkFatal> {
    let runtime = |msg: String| AwkFatal { msg, code: 2 };

    for r in rules {
        if vm.exit_code.is_some() || vm.aborted() {
            break;
        }
        if matches!(r.pat, AwkPat::Begin) {
            vm.exec_block(&r.body, 0).map_err(runtime)?;
        }
    }

    let mut range_active = vec![false; rules.len()];
    let has_non_begin = rules.iter().any(|r| !matches!(r.pat, AwkPat::Begin));
    if has_non_begin {
        // The loop and `getline` pull from the same cursor, so a record consumed by
        // `getline` inside a rule is never handed to the rules a second time.
        while vm.exit_code.is_none() && !vm.aborted() && vm.next_main_record()? {
            vm.next_flag = false;
            for (rule_idx, r) in rules.iter().enumerate() {
                if vm.next_flag || vm.exit_code.is_some() || vm.aborted() {
                    break;
                }
                if awk_rule_matches(vm, &r.pat, &mut range_active[rule_idx]).map_err(runtime)? {
                    vm.exec_block(&r.body, 0).map_err(runtime)?;
                }
            }
            if vm.out.len() >= AWK_OUT_BUF_BYTES {
                vm.flush_out();
            }
        }
    }

    let pending_exit = vm.exit_code.take();
    // A `next` on the last record ends that record's rules only: END rules always run.
    vm.next_flag = false;
    if !vm.aborted() {
        for r in rules {
            if vm.exit_code.is_some() || vm.aborted() {
                break;
            }
            if matches!(r.pat, AwkPat::End) {
                vm.exec_block(&r.body, 0).map_err(runtime)?;
            }
        }
    }
    Ok(pending_exit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn awk_programs_tell_how_they_use_their_input() {
        for (program, operands, reads, stops_early) in [
            ("{print}", "", true, false),
            ("{print; exit}", "", true, true),
            ("/exit/{print \"getline\"}", "", true, false),
            ("{n++} END{exit n}", "", true, false),
            ("END{print NR}", "", true, false),
            ("NR==1", "", true, false),
            ("BEGIN{print 1}", "", false, false),
            ("BEGIN {\n  print 1\n}\n", "", false, false),
            ("BEGIN{exit 3}", "", false, false),
            ("BEGIN{getline; print}", "", true, true),
            ("BEGIN{getline x; print}", "", true, true),
            ("BEGIN{getline a[1]; print}", "", true, true),
            ("BEGIN{while((getline l < \"f\")>0) n++}", "", false, false),
            ("BEGIN{getline a[1] < \"f\"}", "", false, false),
            ("BEGIN{getline l < \"-\"}", "", true, true),
            ("BEGIN{\"date\" | getline d}", "", false, false),
            ("BEGIN{system(\"cat\")}", "", true, true),
            ("BEGIN{print 1} {print}", "", true, false),
            ("function f(x){return x}\nBEGIN{f(1)}", "", false, false),
            ("{print}", "v=1", true, false),
            ("{print}", "v=1 file", false, false),
            ("{print}", "file -", true, false),
            ("{print; exit}", "file", false, false),
        ] {
            let mut args = vec![program.to_string()];
            args.extend(operands.split_whitespace().map(str::to_string));
            let input = awk_input(&args);
            assert_eq!((input.reads, input.stops_early), (reads, stops_early), "{program} {operands}");
        }
    }

    #[test]
    fn replay_stat_format_and_printf() {
        let dir = std::env::temp_dir().join(format!("fastsh_stat_fmt_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("f"), "hello").unwrap();
        let run = |flag: &str, format: &str| {
            run_stat_sync(
                &[flag.into(), format.into(), "f".into()],
                &dir,
                &test_exec_ctx(),
            )
        };
        let (rc, text, err) = run(
            "-c",
            "%x|%y|%z|%w|%X|%Y|%Z|%W|%U|%G|%u|%g|%h|%i|%o|%d|%t|%T|%b|%B",
        );
        assert_eq!(rc, 0, "{err}");
        let fields: Vec<_> = text.trim_end().split('|').collect();
        let time = RegexMatcherBuilder::new()
            .build(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{9} [+-]\d{4}$")
            .unwrap();
        for field in &fields[..4] {
            assert!(time.is_match(field.as_bytes()).unwrap(), "{field}");
        }
        assert!(fields[8..10]
            .iter()
            .all(|f| !f.is_empty() && !f.contains('%')));
        for field in fields[4..8].iter().chain(&fields[10..]) {
            assert!(field.parse::<u64>().is_ok(), "{field}");
        }
        assert_eq!(fields[12], "1");
        assert_eq!(&fields[16..18], &["0", "0"]);
        assert_eq!(fields[19], "1024");
        assert_eq!(run("--printf", r"%n\t%s\n%%").1, "f\t5\n%");
        assert_eq!(run("-c", r"%n\n").1, "f\\n\n");
        let (rc, text, err) = run("-c", "%Q");
        assert_eq!(rc, 1);
        assert!(text.is_empty() && err.contains("%Q"), "{err}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn awk_printf_uses_its_format_once_and_leaves_values_alone() {
        // In awk printf, %s values must never be escape-decoded.
        let awk_out = format_awk_printf("%s\n", &[r"a\nb".into()]);
        assert_eq!(awk_out, "a\\nb\n");

        // awk printf must NOT repeat format string across extra args (Issue #19)
        let awk_no_repeat = format_awk_printf("%s,", &["a".into(), "b".into(), "c".into()]);
        assert_eq!(awk_no_repeat, "a,");
    }

    #[test]
    fn awk_byte_escapes_forming_utf8_emit_the_character() {
        // A run of byte escapes that spells a UTF-8 sequence is that character.
        assert_eq!(
            unescape_awk_string(r"\303\251|\xe2\x9c\x93|\xf0\x9f\x98\x80|\xc3A|\xz"),
            "é|✓|😀|\u{c3}A|xz"
        );
    }

    #[test]
    fn fold_wraps_spaces_and_multibyte_utf8() {
        let mut out = String::new();
        wrap_fold_line("hello world again", 10, true, false, &mut out);
        assert_eq!(out, "hello \nworld \nagain\n");

        let mut utf = String::new();
        wrap_fold_line("αβγδεζ", 3, false, false, &mut utf);
        assert_eq!(utf, "αβγ\nδεζ\n");
    }

    #[tokio::test]
    async fn awk_fs_split_regex_and_preset_nr() {
        let res = crate::shell::run_command(
            r#"printf '%s\n' 'a:b12c:d' | awk -v FS=: -v OFS='|' '{ n = split($2, arr, /[0-9]+/); print $1, arr[1], arr[2], n }'"#,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert_eq!(res.stdout.trim(), "a|b|c|2");

        let pinned_res = crate::shell::run_command("awk -v NR=5 'BEGIN { print NR }'", None, None)
            .await
            .unwrap();
        assert_eq!(pinned_res.exit_code, 0, "stderr: {}", pinned_res.stderr);
        assert_eq!(pinned_res.stdout, "5\n");
    }

    #[tokio::test]
    async fn awk_and_nl_width_and_precision_are_capped() {
        let awk_p = crate::shell::run_command(
            "awk 'BEGIN { printf \"%9999s\", \"ok\" }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(awk_p.exit_code, 0, "stderr: {}", awk_p.stderr);
        assert_eq!(awk_p.stdout.len(), 9999);
        assert!(awk_p.stdout.ends_with("ok"));
        let line = "awk 'BEGIN { printf \"%*s\", 9999, \"ok\" }'";
        let from_arg = crate::shell::run_command(line, None, None).await.unwrap();
        assert_eq!((from_arg.exit_code, from_arg.stdout.len()), (0, 9999));
        for format in ["\"%*s\", 9999999", "\"%.*s\", 9999"] {
            let line = format!("awk 'BEGIN {{ printf {format}, \"ok\" }}'");
            let refused = crate::shell::run_command(&line, None, None).await.unwrap();
            assert_eq!((refused.exit_code, refused.stdout.as_str()), (2, ""), "{line}");
            assert!(refused.stderr.contains("limit"), "{}", refused.stderr);
        }

        let nl_w = crate::shell::run_command("printf 'hello\\n' | nl -w 999999999", None, None)
            .await
            .unwrap();
        assert_eq!(nl_w.exit_code, 0, "stderr: {}", nl_w.stderr);
        assert!(nl_w.stdout.len() <= MAX_FMT_WIDTH + 32);
        assert!(nl_w.stdout.contains("1\thello"));
    }

    #[test]
    fn dirname_handles_root_and_drive_root_cleanly() {
        let ctx = ExecCtx {
            stats: Arc::new(ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        let cwd = Path::new(".");
        for (input, expected) in [
            ("/", "/\n"),
            ("///", "/\n"),
            ("C:/", "C:/\n"),
            (r"C:\", "C:/\n"),
            ("C:", "C:/\n"),
            ("foo", ".\n"),
            ("a/b", "a\n"),
        ] {
            let (code, out, err) =
                run_path_util_sync(PathUtilKind::Dirname, &[input.into()], cwd, &ctx);
            assert_eq!(code, 0, "input={input} err={err}");
            assert_eq!(out, expected, "input={input}");
        }
    }

    #[tokio::test]
    async fn awk_pratt_parser_unified_val_and_fail_closed_regressions() {
        // 1. !seen[$0]++ deduplication (both as pattern and inside block)
        let dedup = crate::shell::run_command(
            "printf 'a\\nb\\na\\nc\\nb\\n' | awk '!seen[$0]++'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(dedup.exit_code, 0, "stderr: {}", dedup.stderr);
        assert_eq!(dedup.stdout.replace("\r\n", "\n"), "a\nb\nc\n");

        // 2. `$1 in a` membership without auto-vivification
        let mem = crate::shell::run_command(
            "printf 'k1\\nk2\\nk3\\n' | awk 'BEGIN { a[\"k1\"]=1; a[\"k3\"]=1 } $1 in a { print $1 } END { print length(a) }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(mem.exit_code, 0, "stderr: {}", mem.stderr);
        assert_eq!(mem.stdout.replace("\r\n", "\n"), "k1\nk3\n2\n");

        // 3. Concatenation vs arithmetic precedence: `"v=" $1 + 1`
        let prec = crate::shell::run_command(
            "printf '5\\n' | awk '{ print \"v=\" $1 + 1 }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(prec.exit_code, 0, "stderr: {}", prec.stderr);
        assert_eq!(prec.stdout.trim(), "v=6");

        // 4. `print($1,$2)` parenthesized multi-arg print + `-v OFS='\t'` escape handling
        let print_paren = crate::shell::run_command(
            "printf 'alpha beta\\n' | awk -v OFS='\\t' '{ print($1,$2) }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(print_paren.exit_code, 0, "stderr: {}", print_paren.stderr);
        assert_eq!(print_paren.stdout, "alpha\tbeta\n");

        // 5. `/START/,/END/` range pattern (including multiple ranges)
        let range = crate::shell::run_command(
            "printf 'skip\\nSTART\\nin1\\nin2\\nEND\\nmid\\nSTART\\nEND\\nafter\\n' | awk '/START/,/END/'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(range.exit_code, 0, "stderr: {}", range.stderr);
        assert_eq!(
            range.stdout.replace("\r\n", "\n"),
            "START\nin1\nin2\nEND\nSTART\nEND\n"
        );

        // 6. `length(arr)` after split / insert / delete
        let arr_len = crate::shell::run_command(
            "awk 'BEGIN { n = split(\"x:y:z\", a, \":\"); delete a[2]; print n, length(a) }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(arr_len.exit_code, 0, "stderr: {}", arr_len.stderr);
        assert_eq!(arr_len.stdout.trim(), "3 2");

        // 7. Numeric vs string comparison semantics (`$1 > 5` on "20" vs "5")
        let cmp_res = crate::shell::run_command(
            "printf '20\\n4\\n' | awk '$1 > 5 { print $1 }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(cmp_res.exit_code, 0, "stderr: {}", cmp_res.stderr);
        assert_eq!(cmp_res.stdout.trim(), "20");

        // 8. Fail-closed syntax errors and depth overflow MUST return exit 2 (never silent "" + exit 0)
        let deep_awk = format!("awk 'BEGIN {{ print {}1{} }}'", "(".repeat(200), ")".repeat(200));
        for bad_cmd in [
            "awk '1 +'",
            "awk '{ 1 + }'",
            "awk 'BEGIN { print (1 }'",
            "awk 'BEGIN { \"unterminated }'",
            "awk 'BEGIN { /unterminated }'",
            "awk 'BEGIN { nope_fn(1) }'",
            "awk -v bad_no_eq '{print}'",
            deep_awk.as_str(),
        ] {
            // Under --root nothing is handed to a host awk, so this is the built-in's own answer.
            let root = std::env::temp_dir();
            let cwd = root.to_string_lossy().into_owned();
            let r = crate::shell::run_command_with_root(bad_cmd, Some(&cwd), None, Some(&root))
                .await
                .unwrap();
            assert_eq!(r.exit_code, 2, "expected exit 2 for `{bad_cmd}`, got out=`{}` err=`{}`", r.stdout, r.stderr);
        }
    }

    #[tokio::test]
    async fn posix_flags_and_64bit_printf_edge_cases() {
        let base = std::env::temp_dir().join(format!("fastsh_t2_flags_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("a.txt"), "one\n").unwrap();
        let cwd_str = base.to_string_lossy().into_owned();

        // cut -sf1 and cut -b1-5
        let cut_sf = crate::shell::run_command("printf 'a:b\\nnodelim\\nc:d\\n' | cut -d: -sf1", None, None)
            .await
            .unwrap();
        assert_eq!(cut_sf.exit_code, 0, "stderr: {}", cut_sf.stderr);
        assert_eq!(cut_sf.stdout.replace("\r\n", "\n"), "a\nc\n");

        let cut_b = crate::shell::run_command("printf 'abcdefg\\n' | cut -b1-5", None, None)
            .await
            .unwrap();
        assert_eq!(cut_b.exit_code, 0, "stderr: {}", cut_b.stderr);
        assert_eq!(cut_b.stdout.trim(), "abcde");

        // tee -ai cluster
        let tee_ai = crate::shell::run_command(
            "printf 'two\\n' | tee -ai a.txt",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(tee_ai.exit_code, 0, "stderr: {}", tee_ai.stderr);
        assert_eq!(fs::read_to_string(base.join("a.txt")).unwrap(), "one\ntwo\n");

        // xargs -0r and --max-procs=
        let xargs_0r_empty = crate::shell::run_command("printf '' | xargs -0r echo nope", None, None)
            .await
            .unwrap();
        assert_eq!(xargs_0r_empty.exit_code, 0);
        assert!(xargs_0r_empty.stdout.is_empty());

        let xargs_0r_data = crate::shell::run_command(
            "printf 'x\\0y\\0' | xargs -0r --max-procs=2 -n1 echo",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(xargs_0r_data.exit_code, 0, "stderr: {}", xargs_0r_data.stderr);
        assert_eq!(xargs_0r_data.stdout.replace("\r\n", "\n"), "x\ny\n");

        // du --summarize --human-readable
        let du_sum = crate::shell::run_command("du --summarize --human-readable .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(du_sum.exit_code, 0, "stderr: {}", du_sum.stderr);
        assert!(du_sum.stdout.contains(".\n"));

        // printf preserves negative numeric args & 64-bit ints & %#x
        let p_neg = crate::shell::run_command("printf '%d' -5", None, None).await.unwrap();
        assert_eq!(p_neg.exit_code, 0);
        assert_eq!(p_neg.stdout, "-5");

        let p_64 = crate::shell::run_command("printf '%d %#x' 9007199254740993 255", None, None)
            .await
            .unwrap();
        assert_eq!(p_64.exit_code, 0);
        assert_eq!(p_64.stdout, "9007199254740993 0xff");

        // Invalid bounded integer flags fail closed
        for bad in [
            "printf 'x\\n' | xargs --max-procs=-1 echo",
            "printf 'x\\n' | xargs --max-procs=abc echo",
            "printf 'x\\n' | xargs -n 0 echo",
            "printf 'x\\n' | nl -w 0",
            "printf 'x\\n' | nl -w -3",
            "printf 'x\\n' | fold -w 0",
            "printf 'x\\n' | fold -w abc",
            "du -d -1 .",
        ] {
            let r = crate::shell::run_command(bad, Some(&cwd_str), None).await.unwrap();
            assert_ne!(r.exit_code, 0, "expected failure for `{bad}`");
        }

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn wave3_track2_awk_printf_progfile_and_coreutils_polish() {
        let base = std::env::temp_dir().join(format!("fastsh_w3_t2_text_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let outside = base.join("outside");
        fs::create_dir_all(repo.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let repo_str = repo.to_string_lossy().into_owned();

        // 1. [Issue #19] awk POSIX printf (no repeat) + sprintf (no repeat)
        let awk_printf = crate::shell::run_command(
            r#"awk 'BEGIN{printf "%s,", "a","b","c"}'"#,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(awk_printf.exit_code, 0, "stderr: {}", awk_printf.stderr);
        assert_eq!(awk_printf.stdout, "a,");

        let awk_sprintf = crate::shell::run_command(
            r#"awk 'BEGIN{print sprintf("%s,", "a","b","c")}'"#,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(awk_sprintf.exit_code, 0, "stderr: {}", awk_sprintf.stderr);
        assert_eq!(awk_sprintf.stdout, "a,\n");

        // 2. [Issue #19] awk -f <progfile> + --root fence
        fs::write(repo.join("prog.awk"), "BEGIN { sum = 0 }\n{ sum += $1 }\nEND { printf \"%d\\n\", sum }\n").unwrap();
        fs::write(repo.join("nums.txt"), "10\n20\n12\n").unwrap();
        fs::write(outside.join("bad.awk"), "BEGIN { print \"escaped\" }\n").unwrap();

        let awk_f = crate::shell::run_command_with_root(
            "awk -f prog.awk nums.txt",
            Some(&repo_str),
            None,
            Some(&repo),
        )
        .await
        .unwrap();
        assert_eq!(awk_f.exit_code, 0, "stderr: {}", awk_f.stderr);
        assert_eq!(awk_f.stdout, "42\n");

        let awk_f_blocked = crate::shell::run_command_with_root(
            "awk -f ../outside/bad.awk nums.txt",
            Some(&repo_str),
            None,
            Some(&repo),
        )
        .await
        .unwrap();
        assert_ne!(awk_f_blocked.exit_code, 0);
        assert!(awk_f_blocked.stderr.contains("--root"));

        // 3. printf 64-bit, -0xff, %#x, %b, \xHH, \uHHHH, \c
        let pf_res = crate::shell::run_command(
            r#"printf '%d %d %#x %b \x41\u0042 %s\n' 9007199254740993 -0xff 255 'a\tb\012c\x43\u0044' '\x41'"#,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(pf_res.exit_code, 0, "stderr: {}", pf_res.stderr);
        assert_eq!(pf_res.stdout, "9007199254740993 -255 0xff a\tb\ncCD AB \\x41\n");

        // 4. tr: 3-digit octals, full POSIX [:class:], binary/CP932 byte preservation
        let tr_oct = crate::shell::run_command("printf 'a b\\n' | tr ' ' '\\012'", None, None)
            .await
            .unwrap();
        assert_eq!(tr_oct.exit_code, 0, "stderr: {}", tr_oct.stderr);
        assert_eq!(tr_oct.stdout.replace("\r\n", "\n"), "a\nb\n");

        let tr_classes = crate::shell::run_command(
            "printf 'Ab1! \\t\\n' | tr -d '[:punct:][:blank:]' | tr '[:lower:]' '[:upper:]'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(tr_classes.exit_code, 0, "stderr: {}", tr_classes.stderr);
        assert_eq!(tr_classes.stdout.replace("\r\n", "\n"), "AB1\n");

        let tr_xdigit = crate::shell::run_command(
            "printf '09afAFZ!' | tr -cd '[:xdigit:]'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(tr_xdigit.exit_code, 0);
        assert_eq!(tr_xdigit.stdout, "09afAF");

        // Binary / CP932 byte-safety in `tr` (non-UTF-8 bytes [0x8a, 0xbf] preserved verbatim)
        let ctx_plain = ExecCtx {
            stats: Arc::new(ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        let (tr_r, tr_w) = deno_task_shell::pipe();
        let (out_r, mut out_w) = deno_task_shell::pipe();
        let (err_r, mut err_w) = deno_task_shell::pipe();
        let mut writer = tr_w;
        writer.write_all(&[0x8a, 0xbf, b'a', b'b', 0xff]).unwrap();
        drop(writer);
        let tr_code = run_tr_sync(&["a".into(), "A".into()], &ctx_plain, tr_r, &mut out_w, &mut err_w);
        drop(out_w);
        drop(err_w);
        let mut tr_out = Vec::new();
        out_r.pipe_to(&mut tr_out).unwrap();
        let mut tr_err = Vec::new();
        err_r.pipe_to(&mut tr_err).unwrap();
        assert_eq!(tr_code, 0);
        assert_eq!(tr_out, vec![0x8a, 0xbf, b'A', b'b', 0xff]);
        assert!(tr_err.is_empty());

        // 5. cut: true -b byte slicing (non-UTF-8 safe) & error on -f 0 / inverted range -f 5-2
        let bin_file = repo.join("raw.bin");
        fs::write(&bin_file, [0x8a, 0xbf, b'X', b'Y', b'\n']).unwrap();
        let (cut_out_r, mut cut_out_w) = deno_task_shell::pipe();
        let (_cut_err_r, mut cut_err_w) = deno_task_shell::pipe();
        let (_empty_in_r, empty_in_w) = deno_task_shell::pipe();
        drop(empty_in_w);
        let cut_code = run_cut_sync(
            &["-b1-3".into(), "raw.bin".into()],
            &repo,
            &ctx_plain,
            _empty_in_r,
            &mut cut_out_w,
            &mut cut_err_w,
        );
        drop(cut_out_w);
        drop(cut_err_w);
        let mut cut_bytes = Vec::new();
        cut_out_r.pipe_to(&mut cut_bytes).unwrap();
        assert_eq!(cut_code, 0);
        assert_eq!(cut_bytes, vec![0x8a, 0xbf, b'X', b'\n']);

        for bad_cut in [
            "printf 'a:b\\n' | cut -d: -f 0",
            "printf 'a:b\\n' | cut -d: -f 0-2",
            "printf 'a:b\\n' | cut -d: -f 5-2",
            "printf 'abcdef\\n' | cut -b 5-2",
            "printf 'abcdef\\n' | cut -b 0",
        ] {
            let r = crate::shell::run_command(bad_cut, None, None).await.unwrap();
            assert_ne!(r.exit_code, 0, "expected cut error for `{bad_cut}`");
        }

        // 6. stat: -c/--format and 1-line no-newline --lines
        fs::write(repo.join("one_no_nl.txt"), "hello").unwrap();
        fs::write(repo.join("empty.txt"), "").unwrap();
        fs::write(repo.join("two_no_nl.txt"), "a\nb").unwrap();

        let (sc1, sout1, serr1) = run_stat_sync(&["-l".into(), "one_no_nl.txt".into()], &repo, &ctx_plain);
        assert_eq!(sc1, 0, "err: {serr1}");
        assert!(sout1.contains("5\t1 lines\n"), "sout1: {sout1}");

        let (sc0, sout0, serr0) = run_stat_sync(&["--lines".into(), "empty.txt".into()], &repo, &ctx_plain);
        assert_eq!(sc0, 0, "err: {serr0}");
        assert!(sout0.contains("0\t0 lines\n"), "sout0: {sout0}");

        let (sc2, sout2, serr2) = run_stat_sync(&["-l".into(), "two_no_nl.txt".into()], &repo, &ctx_plain);
        assert_eq!(sc2, 0, "err: {serr2}");
        assert!(sout2.contains("3\t2 lines\n"), "sout2: {sout2}");

        let (scf, soutf, serrf) = run_stat_sync(
            &["-c".into(), "%n:%s:%F".into(), "one_no_nl.txt".into()],
            &repo,
            &ctx_plain,
        );
        assert_eq!(scf, 0, "err: {serrf}");
        assert_eq!(soutf, "one_no_nl.txt:5:regular file\n");

        // 7. touch on existing Windows directory succeeds without Access Denied & enforces --root
        let (tc_dir, _tout, terr) = run_touch_sync(&["sub".into()], &repo, &ctx_plain);
        assert_eq!(tc_dir, 0, "touch dir err: {terr}");

        let touch_blocked = crate::shell::run_command_with_root(
            "touch ../outside/newfile.txt",
            Some(&repo_str),
            None,
            Some(&repo),
        )
        .await
        .unwrap();
        assert_ne!(touch_blocked.exit_code, 0);
        assert!(touch_blocked.stderr.contains("--root"));

        // 8. du: Windows drive-letter case normalization + -h remains human-readable while --help works
        let lower_cwd_s = {
            let s = repo.to_string_lossy().into_owned();
            let mut chars = s.chars();
            if let Some(first) = chars.next() {
                format!("{}{}", first.to_ascii_lowercase(), chars.as_str())
            } else {
                s
            }
        };
        let (dc, dout, derr) = run_du_sync(&["-h".into(), ".".into()], Path::new(&lower_cwd_s), &ctx_plain);
        assert_eq!(dc, 0, "du err: {derr}");
        assert!(dout.contains("\t.\n"), "dout: {dout}");
        assert!(dout.contains("\tsub\n"), "dout: {dout}");

        let (dc_abs, dout_abs, derr_abs) = run_du_sync(&["-s".into(), lower_cwd_s.clone()], &repo, &ctx_plain);
        assert_eq!(dc_abs, 0, "du abs err: {derr_abs}");
        if let Some(first_ch) = repo_str.chars().next().filter(|c| c.is_ascii_alphabetic()) {
            let upper_prefix = format!("{}:", first_ch.to_ascii_uppercase());
            assert!(dout_abs.contains(&upper_prefix), "dout_abs: {dout_abs}");
        }

        // 9. xargs -P returns 124 cleanly when aborted by timeout (even when child failed)
        let aborted_ctx = ExecCtx {
            stats: Arc::new(ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        aborted_ctx.stats.abort_flag.store(true, Ordering::Relaxed);
        let (xin_r, mut xin_w) = deno_task_shell::pipe();
        xin_w.write_all(b"a\nb\nc\nd\n").unwrap();
        drop(xin_w);
        let (_xout_r, mut xout_w) = deno_task_shell::pipe();
        let (_xerr_r, mut xerr_w) = deno_task_shell::pipe();
        let x_code = run_xargs_sync(
            &["-P".into(), "2".into(), "-n1".into(), "echo".into()],
            &repo,
            &HashMap::new(),
            &aborted_ctx,
            xin_r,
            &mut xout_w,
            &mut xerr_w,
        );
        assert_eq!(x_code, 124);

        let x_timeout = crate::shell::run_command(
            "printf '1\\n2\\n3\\n4\\n' | xargs -P 2 -n1 awk 'BEGIN{for(i=0;i<90000000;i++){}}'",
            Some(&repo_str),
            Some(150),
        )
        .await
        .unwrap();
        assert_eq!(x_timeout.exit_code, 124, "stderr: {}", x_timeout.stderr);

        // 10. --help / -h exits 0 cleanly across all builtins_text commands
        for cmd in [
            "awk --help",
            "awk -h",
            "printf --help",
            "printf -h",
            "tr --help",
            "tr -h",
            "cut --help",
            "cut -h",
            "tee --help",
            "tee -h",
            "xargs --help",
            "xargs -h",
            "nl --help",
            "nl -h",
            "stat --help",
            "stat -h",
            "du --help",
            "basename --help",
            "basename -h",
            "dirname --help",
            "dirname -h",
            "realpath --help",
            "realpath -h",
            "touch --help",
            "touch -h",
            "which --help",
            "which -h",
            "env --help",
            "env -h",
            "fold --help",
            "fold -h",
            "compact --help",
            "compact -h",
        ] {
            let r = crate::shell::run_command(cmd, Some(&repo_str), None).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert!(r.stdout.starts_with("usage: "), "cmd={cmd} out={}", r.stdout);
            assert!(r.stderr.is_empty(), "cmd={cmd} stderr={}", r.stderr);
        }

        workspace_cache::global().unwatch_root(&repo);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn printf_leading_dash_formats_double_dash_help_and_star_width() {
        for (cmd, expected) in [
            ("printf '-%s' ok", "-ok"),
            ("printf '-hello'", "-hello"),
            ("printf -- '-%s' ok", "-ok"),
            ("printf -- '-h'", "-h"),
            ("printf '-h %s' x", "-h x"),
            ("printf '%*s' 4 a", "   a"),
            ("printf '%*s' -4 a", "a   "),
            ("printf '%.*s' 3 hello", "hel"),
            ("printf '%*.*f' 8 2 3.14159", "    3.14"),
        ] {
            let r = crate::shell::run_command(cmd, None, None).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(r.stdout, expected, "cmd={cmd}");
            assert!(r.stderr.is_empty(), "cmd={cmd} stderr={}", r.stderr);
        }

        for help_cmd in ["printf --help", "printf -h"] {
            let r = crate::shell::run_command(help_cmd, None, None).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={help_cmd} stderr={}", r.stderr);
            assert!(r.stdout.starts_with("usage: "), "cmd={help_cmd} out={}", r.stdout);
            assert!(r.stderr.is_empty(), "cmd={help_cmd} stderr={}", r.stderr);
        }
    }

    #[tokio::test]
    async fn date_hostname_whoami_printenv_time_zero_spawn_and_edge_cases() {
        // 1. date: GNU default layout, -u, -I / -Iseconds, single-pass %%Y escape, --help, errors
        let r = crate::shell::run_command("date -u", None, None).await.unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert!(r.used_builtin && !r.used_external);
        let d_fields: Vec<&str> = r.stdout.split_whitespace().collect();
        assert_eq!(d_fields.len(), 6, "GNU `%a %b %e %H:%M:%S %Z %Y`: {}", r.stdout);
        assert_eq!(d_fields[4], "UTC", "{}", r.stdout);
        assert_eq!(d_fields[3].len(), 8, "{}", r.stdout);

        let r_local = crate::shell::run_command("date", None, None).await.unwrap();
        assert_eq!(r_local.exit_code, 0, "{}", r_local.stderr);
        assert_eq!(r_local.stdout.split_whitespace().count(), 6, "{}", r_local.stdout);
        assert!(r_local.stdout.split_whitespace().nth(4).unwrap().starts_with("UTC"));

        let r_iso = crate::shell::run_command("date -I", None, None).await.unwrap();
        assert_eq!(r_iso.exit_code, 0);
        let iso_s = r_iso.stdout.trim();
        assert_eq!(iso_s.len(), 10, "{iso_s}");
        assert_eq!(&iso_s[4..5], "-");

        let r_isec = crate::shell::run_command("date -u -Iseconds", None, None).await.unwrap();
        assert_eq!(r_isec.exit_code, 0);
        let isec_s = r_isec.stdout.trim();
        assert!(isec_s.ends_with('Z') && &isec_s[10..11] == "T", "{isec_s}");
        assert_eq!(isec_s.len(), 20, "{isec_s}");

        let r_isec_local = crate::shell::run_command("date -Iseconds", None, None).await.unwrap();
        assert_eq!(r_isec_local.exit_code, 0);
        let isl = r_isec_local.stdout.trim();
        assert_eq!(isl.len(), 25, "local ISO carries +HH:MM offset: {isl}");
        assert!(matches!(&isl[19..20], "+" | "-") && &isl[22..23] == ":", "{isl}");

        let (code, out, err) = run_date_sync(&["+%Q".to_string()]);
        assert_eq!((code, out.as_str()), (1, ""));
        assert!(err.contains("unsupported format specifier '%Q'"), "{err}");

        let r_esc = crate::shell::run_command("date -u +%%Y-%Y-%Z", None, None).await.unwrap();
        assert_eq!(r_esc.exit_code, 0, "{}", r_esc.stderr);
        assert!(
            r_esc.stdout.starts_with("%Y-20") && r_esc.stdout.trim_end().ends_with("-UTC"),
            "single-pass %%Y failed: {}",
            r_esc.stdout
        );

        let r_bad_date = crate::shell::run_command("date --bogus", None, None).await.unwrap();
        assert_ne!(r_bad_date.exit_code, 0);

        // 2. hostname & whoami: zero-spawn, honest flag rejection, env override
        let r_host = crate::shell::run_command("hostname", None, None).await.unwrap();
        assert_eq!(r_host.exit_code, 0, "{}", r_host.stderr);
        assert!(r_host.used_builtin && !r_host.used_external);
        assert!(!r_host.stdout.trim().is_empty());

        let r_host_ip = crate::shell::run_command("hostname -I", None, None).await.unwrap();
        assert_ne!(r_host_ip.exit_code, 0, "hostname -I must not lie with hostname");

        let r_host_env = crate::shell::run_command("COMPUTERNAME=custombox hostname -s", None, None)
            .await
            .unwrap();
        assert_eq!(r_host_env.exit_code, 0);
        assert_eq!(r_host_env.stdout.trim(), "custombox");

        let r_who = crate::shell::run_command("whoami", None, None).await.unwrap();
        assert_eq!(r_who.exit_code, 0, "{}", r_who.stderr);
        assert!(r_who.used_builtin && !r_who.used_external);
        assert!(!r_who.stdout.trim().is_empty());

        let r_who_env = crate::shell::run_command("USERDOMAIN=DEV USERNAME=alice whoami", None, None)
            .await
            .unwrap();
        assert_eq!(r_who_env.exit_code, 0);
        assert_eq!(r_who_env.stdout.trim(), r"DEV\alice");

        // 3. printenv: direct env, missing var exit 1, multi-var, env -i isolation, -0
        let r_pe = crate::shell::run_command("printenv PATH", None, None).await.unwrap();
        assert_eq!(r_pe.exit_code, 0, "{}", r_pe.stderr);
        assert!(r_pe.used_builtin && !r_pe.used_external);
        assert!(!r_pe.stdout.trim().is_empty());

        let r_pe_miss = crate::shell::run_command("printenv FASTSH_MISSING_VAR_XYZ", None, None)
            .await
            .unwrap();
        assert_eq!(r_pe_miss.exit_code, 1);

        let r_pe_clean = crate::shell::run_command("env -i printenv", None, None).await.unwrap();
        assert_eq!(r_pe_clean.exit_code, 0, "{}", r_pe_clean.stderr);
        assert!(
            r_pe_clean.stdout.is_empty(),
            "env -i printenv must not leak host env: {}",
            r_pe_clean.stdout
        );

        let r_pe_clean_path = crate::shell::run_command("env -i printenv PATH", None, None)
            .await
            .unwrap();
        assert_eq!(r_pe_clean_path.exit_code, 1);

        let r_pe_null = crate::shell::run_command("env -i A=1 B=2 printenv -0 A B", None, None)
            .await
            .unwrap();
        assert_eq!(r_pe_null.exit_code, 0, "{}", r_pe_null.stderr);
        assert_eq!(r_pe_null.stdout, "1\x002\x00");

        // 4. time: zero-spawn builtin, -p, stdin forwarding, missing cmd, external attribution
        let r_time = crate::shell::run_command("time echo hi", None, None).await.unwrap();
        assert_eq!(r_time.exit_code, 0, "{}", r_time.stderr);
        assert!(r_time.used_builtin && !r_time.used_external);
        assert_eq!(r_time.stdout, "hi\n");
        assert!(r_time.stderr.contains("real\t"), "{}", r_time.stderr);

        let r_time_p = crate::shell::run_command("time -p echo hi", None, None).await.unwrap();
        assert_eq!(r_time_p.exit_code, 0, "{}", r_time_p.stderr);
        assert!(r_time_p.stderr.contains("real "), "{}", r_time_p.stderr);

        let r_time_pipe = crate::shell::run_command("echo timed_stdin | time cat", None, None)
            .await
            .unwrap();
        assert_eq!(r_time_pipe.exit_code, 0, "{}", r_time_pipe.stderr);
        assert_eq!(r_time_pipe.stdout, "timed_stdin\n");
        assert!(r_time_pipe.stderr.contains("real\t"), "{}", r_time_pipe.stderr);

        let r_time_missing = crate::shell::run_command("time", None, None).await.unwrap();
        assert_eq!(r_time_missing.exit_code, 2);

        let r_time_ext = crate::shell::run_command("time cmd /c echo ext_ok", None, None)
            .await
            .unwrap();
        assert_eq!(r_time_ext.exit_code, 0, "{}", r_time_ext.stderr);
        assert!(r_time_ext.used_external, "external cmd under time must set used_external");
        assert_eq!(r_time_ext.stdout.trim(), "ext_ok");

        // 5. --help works on all five new built-ins
        for help_cmd in [
            "date --help",
            "hostname --help",
            "whoami --help",
            "printenv --help",
            "time --help",
        ] {
            let r = crate::shell::run_command(help_cmd, None, None).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={help_cmd} stderr={}", r.stderr);
            assert!(r.stdout.starts_with("usage: "), "cmd={help_cmd} out={}", r.stdout);
        }

        // 6. Verify jq postfix slicing/indexing from PR #22 already works on main's Pratt parser
        let r_jq1 = crate::shell::run_command(r#"echo '{"a":1,"b":2,"c":3}' | jq -c to_entries[0]"#, None, None)
            .await
            .unwrap();
        assert_eq!(r_jq1.exit_code, 0, "{}", r_jq1.stderr);
        assert!(r_jq1.stdout.contains(r#""key":"a""#), "{}", r_jq1.stdout);
        let r_jq2 = crate::shell::run_command(r#"echo '{"a":1,"b":2,"c":3}' | jq -c keys_unsorted[0:2][]"#, None, None)
            .await
            .unwrap();
        assert_eq!(r_jq2.exit_code, 0, "{}", r_jq2.stderr);
        assert!(r_jq2.stdout.contains("\"a\"") && r_jq2.stdout.contains("\"b\""), "{}", r_jq2.stdout);
    }

    #[tokio::test]
    async fn awk_deep_chains_reject_cleanly_and_drop_iteratively() {
        // 1. Moderate valid chain succeeds
        let ok_sum = vec!["1"; 33].join("+");
        let r_ok = crate::shell::run_command(
            &format!("awk 'BEGIN {{ print {ok_sum} }}'"),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_ok.exit_code, 0, "stderr={}", r_ok.stderr);
        assert_eq!(r_ok.stdout.trim(), "33");

        // 2. Reported 25,000 `+` chain + implicit concat + cross-precedence chains fail cleanly
        let plus_25k = format!("BEGIN {{ print {} }}", vec!["1"; 25_001].join("+"));
        let err_plus = parse_awk_program(&plus_25k).unwrap_err();
        assert!(err_plus.contains("maximum depth"), "err={err_plus}");

        let concat_25k = format!("BEGIN {{ print {} }}", vec!["\"a\""; 25_001].join(" "));
        let err_concat = parse_awk_program(&concat_25k).unwrap_err();
        assert!(err_concat.contains("maximum depth"), "err={err_concat}");

        let cross_prec = format!(
            "BEGIN {{ print {}+{} }}",
            vec!["1"; 41].join("*"),
            vec!["1"; 40].join("+")
        );
        assert!(parse_awk_program(&cross_prec).is_err());

        // End-to-end via `awk -f` temp file (matches issue #50 repro)
        let awk_dir = std::env::temp_dir();
        let awk_name = format!("fastsh_awk_depth_repro_{}.awk", std::process::id());
        let awk_file = awk_dir.join(&awk_name);
        std::fs::write(&awk_file, &plus_25k).unwrap();
        // Under --root the built-in reads the file itself instead of handing it to a host awk.
        let r_awk = crate::shell::run_command_with_root(
            &format!("awk -f {awk_name}"),
            Some(&awk_dir.to_string_lossy()),
            None,
            Some(&awk_dir),
        )
        .await
        .unwrap();
        let _ = std::fs::remove_file(&awk_file);
        assert_eq!(r_awk.exit_code, 2, "stderr={}", r_awk.stderr);
        assert!(r_awk.stderr.contains("maximum depth"), "stderr={}", r_awk.stderr);

        // 3. Tight-stack guard (512 KiB in debug -> guarantees wide ARM64 2 MiB headroom)
        std::thread::Builder::new()
            .name("awk_tight_stack".into())
            .stack_size(512 * 1024)
            .spawn(|| {
                let parens = format!("BEGIN {{ print {}1{} }}", "(".repeat(200), ")".repeat(200));
                assert!(parse_awk_program(&parens).is_err());
                let negs = format!("BEGIN {{ print {}1 }}", "-".repeat(200));
                assert!(parse_awk_program(&negs).is_err());
                let calls = format!("BEGIN {{ print {}1{} }}", "int(".repeat(200), ")".repeat(200));
                assert!(parse_awk_program(&calls).is_err());

                // `getline`, `close()` and output redirection recurse through the same
                // guarded parser: 200-deep nesting is rejected, not overflowed.
                let getlines = format!("BEGIN {{ r = {}\"f\" }}", "getline < ".repeat(200));
                let err = parse_awk_program(&getlines).unwrap_err();
                assert!(err.contains("maximum depth"), "err={err}");
                let closes =
                    format!("BEGIN {{ r = {}\"f\"{} }}", "close(".repeat(200), ")".repeat(200));
                assert!(parse_awk_program(&closes).is_err());
                let target =
                    format!("BEGIN {{ print 1 > {}\"f\"{} }}", "(".repeat(200), ")".repeat(200));
                assert!(parse_awk_program(&target).is_err());
                let printf_target = format!(
                    "BEGIN {{ printf \"%s\", 1 >> {}\"f\"{} }}",
                    "(".repeat(200),
                    ")".repeat(200)
                );
                assert!(parse_awk_program(&printf_target).is_err());

                // Nesting inside the limit parses AND evaluates on the same tight stack.
                const NEST: usize = 24;
                let mut vm = AwkVm::default();
                let getline_ok =
                    format!("BEGIN {{ r = {}\"missing\" }}", "getline < ".repeat(NEST));
                let rules = parse_awk_program(&getline_ok).unwrap();
                assert!(awk_run_rules(&mut vm, &rules).is_ok());
                // No I/O context: every level fails to open its file and yields -1.
                assert_eq!(vm.get_var("r").as_num(), -1.0);

                let close_ok =
                    format!("BEGIN {{ r = {}\"x\"{} }}", "close(".repeat(NEST), ")".repeat(NEST));
                let rules = parse_awk_program(&close_ok).unwrap();
                assert!(awk_run_rules(&mut vm, &rules).is_ok());
                assert_eq!(vm.get_var("r").as_num(), -1.0);

                let dir = std::env::temp_dir()
                    .join(format!("fastsh_awk_tight_stack_{}", std::process::id()));
                let _ = fs::remove_dir_all(&dir);
                fs::create_dir_all(&dir).unwrap();
                let mut io_vm = AwkVm {
                    io: AwkIo {
                        ctx: Some(test_exec_ctx()),
                        cwd: dir.clone(),
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let redirect_ok = format!(
                    "BEGIN {{ print \"deep\" > {open}\"out.txt\"{close}; printf \"%s\\n\", \"er\" >> {open}\"out.txt\"{close}; r = close({open}\"out.txt\"{close}) }}",
                    open = "(".repeat(NEST),
                    close = ")".repeat(NEST)
                );
                let rules = parse_awk_program(&redirect_ok).unwrap();
                let ran = awk_run_rules(&mut io_vm, &rules);
                assert!(io_vm.close_all_streams().is_none());
                let written = fs::read_to_string(dir.join("out.txt"));
                let _ = fs::remove_dir_all(&dir);
                assert!(ran.is_ok(), "{ran:?}");
                assert_eq!(io_vm.get_var("r").as_num(), 0.0);
                assert_eq!(written.unwrap(), "deep\ner\n");
            })
            .unwrap()
            .join()
            .unwrap();

        // 4. Synthetic 50,000-deep AwkExpr and AwkStmt drop iteratively without stack overflow
        let mut deep_expr = AwkExpr::Num(1.0);
        for _ in 0..50_000 {
            deep_expr = AwkExpr::BinOp {
                op: AwkBinOp::Add,
                lhs: Box::new(deep_expr),
                rhs: Box::new(AwkExpr::Num(1.0)),
            };
        }
        drop(deep_expr);

        let mut deep_stmt = AwkStmt::Noop;
        for _ in 0..50_000 {
            deep_stmt = AwkStmt::If {
                cond: AwkExpr::Num(0.0),
                then_b: vec![deep_stmt],
                else_b: Vec::new(),
            };
        }
        drop(deep_stmt);
    }

    #[tokio::test]
    async fn awk_field_index_cap_exits_2_and_skips_end() {
        let r = crate::shell::run_command(
            "printf 'hello\\n' | awk '{ $2000000 = 1 } END { print \"end\" }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 2, "stdout={} stderr={}", r.stdout, r.stderr);
        assert!(
            r.stderr.contains("exceeds maximum") && r.stderr.contains("2000000"),
            "{}",
            r.stderr
        );
        assert!(!r.stdout.contains("end"), "{}", r.stdout);
    }

    #[tokio::test]
    async fn awk_ends_with_an_error_when_a_value_grows_too_large() {
        for program in [
            r#"BEGIN{OFS=sprintf("%1000000s","")} { $1000000 = 1; print NF }"#,
            r#"BEGIN{OFS=sprintf("%2000s","")} { NF = 1000000; print NF }"#,
            r#"{ s = sprintf("%1000000s", ""); while (1) s = s s }"#,
            r#"{ s = sprintf("%1000000s", ""); while (1) gsub(/ +/, "&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&", s) }"#,
        ] {
            let r = crate::shell::run_command(&format!("echo a | awk '{program}'"), None, None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 2, "{program}: {}", r.stdout);
            assert!(r.stderr.contains("too much memory"), "{program}: {}", r.stderr);
        }
    }

    #[tokio::test]
    async fn jq_ends_with_an_error_when_a_value_grows_too_large() {
        let jq = async |filter: &str| {
            crate::shell::run_command(&format!("jq -n '{filter}'"), None, None)
                .await
                .unwrap()
        };
        for filter in [
            "reduce range(40) as $i ([1]; . + .) | length",
            "reduce range(40) as $i ([1]; [., .] | add) | length",
        ] {
            let r = jq(filter).await;
            assert_ne!(r.exit_code, 0, "{filter}: {}", r.stdout);
            assert!(r.stderr.contains("memory limit exceeded"), "{filter}: {}", r.stderr);
        }
        // Short-lived copies are not counted against the script.
        let r = jq("[range(100000)] as $big | [range(100) | $big + [.] | length] | add").await;
        assert_eq!(r.stdout.trim(), "10000100", "{}", r.stderr);
    }

    #[tokio::test]
    async fn awk_nf_assignment_rebuilds_record_and_split_skips_empty_matches() {
        let r = crate::shell::run_command(
            "printf 'a b c\\n' | awk '{ NF = 2; print $0 \"|\" $3 \"|\" NF }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(r.stdout.trim(), "a b||2");

        let r_grow = crate::shell::run_command(
            "printf 'a b\\n' | awk 'BEGIN { OFS = \"-\" } { NF = 4; print; print NF }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_grow.exit_code, 0, "{}", r_grow.stderr);
        assert_eq!(r_grow.stdout, "a-b--\n4\n");

        let r_split = crate::shell::run_command(
            "awk 'BEGIN { n = split(\"a  b\", arr, / */); print n, arr[1], arr[2] }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_split.exit_code, 0, "{}", r_split.stderr);
        assert_eq!(r_split.stdout.trim(), "2 a b");
    }

    #[tokio::test]
    async fn text_builtins_treat_dev_null_as_empty_operand() {
        let dir = std::env::temp_dir().join(format!("fastsh_bt_devnull_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("f.txt"), "x y\n").unwrap();
        let cwd_s = dir.to_string_lossy().into_owned();
        for cmd in [
            "awk '{print $1}' /dev/null",
            "awk -f /dev/null f.txt",
            "cut -f1 /dev/null",
            "cut -d' ' -f1 NUL",
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd_s), None).await.unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert!(r.stdout.is_empty(), "{cmd}: {}", r.stdout);
            assert!(r.stderr.is_empty(), "{cmd}: {}", r.stderr);
        }
        let r_awk = crate::shell::run_command("awk '{print $2}' f.txt /dev/null", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r_awk.exit_code, 0, "{}", r_awk.stderr);
        assert_eq!(r_awk.stdout, "y\n");

        let r_stat = crate::shell::run_command("stat -c '%n %s %F' /dev/null", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r_stat.exit_code, 0, "{}", r_stat.stderr);
        assert_eq!(r_stat.stdout.trim(), "/dev/null 0 character special file");
        let r_stat_nul = crate::shell::run_command_with_root("stat NUL", Some(&cwd_s), None, Some(&dir))
            .await
            .unwrap();
        assert_eq!(r_stat_nul.exit_code, 0, "{}", r_stat_nul.stderr);
        assert!(r_stat_nul.stdout.contains("0 bytes"), "{}", r_stat_nul.stdout);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn date_pattern_formats_fixed_utc_instant_and_rejects_unknown_specifiers() {
        // 2026-12-14 13:55:50 UTC was a Monday.
        let secs = days_from_civil(2026, 12, 14) * 86_400 + 13 * 3600 + 55 * 60 + 50;
        assert_eq!(
            format_date_pattern(DATE_DEFAULT_FMT, secs, true).unwrap(),
            "Mon Dec 14 13:55:50 UTC 2026"
        );
        assert_eq!(
            format_date_pattern("%A %B %e|%j|%y|%I%p|%u%w|%z|%:z|%D|%R", secs, true).unwrap(),
            "Monday December 14|348|26|01PM|11|+0000|+00:00|12/14/26|13:55"
        );
        let early = days_from_civil(2026, 3, 5) * 86_400;
        assert_eq!(format_date_pattern("%e|%a", early, true).unwrap(), " 5|Thu");
        assert_eq!(format_date_pattern("100%%", secs, true).unwrap(), "100%");
        let err = format_date_pattern("%Y-%Q", secs, true).unwrap_err();
        assert!(err.contains("unsupported format specifier '%Q'"), "{err}");
        assert!(format_date_pattern("%:x", secs, true).is_err());
    }

    #[test]
    fn local_time_helper_is_consistent_with_its_offset() {
        let secs = 1_800_000_000i64;
        let (y, m, d, h, mi, s, off, zone) = local_ymdhms_from_secs(secs);
        let local_secs = days_from_civil(y as i64, m as i64, d as i64) * 86_400
            + h as i64 * 3600
            + mi as i64 * 60
            + s as i64;
        assert_eq!(local_secs - secs, off as i64);
        assert!(off.abs() <= 18 * 3600);
        assert!(zone.starts_with("UTC") && !zone.contains(' '), "{zone}");
        assert_eq!(utc_offset_label(0), "UTC");
        assert_eq!(utc_offset_label(19_800), "UTC+05:30");
        assert_eq!(utc_offset_label(-28_800), "UTC-08:00");
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    fn test_exec_ctx() -> ExecCtx {
        ExecCtx {
            stats: Arc::new(ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        }
    }

    /// Fresh, empty scratch directory for one test; removed again when dropped, so a failed
    /// assertion never leaves it behind.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("fastsh_bt_{tag}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            // The temp directory can be spelled with a short (8.3) name; tests compare
            // against, and fence on, the canonical spelling.
            Self(crate::shell::canonicalize_clean(&dir).unwrap_or(dir))
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn cwd(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn nested_wrappers_pass_raw_bytes_keep_order_and_bound_depth() {
        let dir = ScratchDir::new("nested_raw");
        let cwd = dir.cwd();
        // Neither valid UTF-8 nor text: any decode/re-encode round trip would change it.
        let payload: Vec<u8> = vec![0xff, 0xfe, 0x00, b'a', 0x80, b'\n', 0xc3, 0x28, 0x00];
        fs::write(dir.path().join("bin.dat"), &payload).unwrap();
        for (cmd, out_name) in [
            ("env cat bin.dat > env.out", "env.out"),
            ("time cat bin.dat > time.out", "time.out"),
            ("echo bin.dat | xargs cat > xargs.out", "xargs.out"),
            (
                "echo bin.dat | xargs -P 2 -n 1 cat > xargs_p.out",
                "xargs_p.out",
            ),
            ("env FOO=1 time env cat bin.dat > chain.out", "chain.out"),
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(
                fs::read(dir.path().join(out_name)).unwrap(),
                payload,
                "{cmd}"
            );
        }

        // `time` still appends its report to the timed command's stderr.
        let r_time = crate::shell::run_command("time echo timed", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r_time.exit_code, 0, "{}", r_time.stderr);
        assert_eq!(r_time.stdout, "timed\n");
        assert!(r_time.stderr.contains("real\t"), "{}", r_time.stderr);

        // Parallel workers buffer whole invocations and replay them in input order.
        let r_par = crate::shell::run_command(
            "printf '1\\n2\\n3\\n4\\n5\\n6\\n7\\n8\\n' | xargs -P 4 -n 1 echo",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_par.exit_code, 0, "{}", r_par.stderr);
        assert_eq!(r_par.stdout, "1\n2\n3\n4\n5\n6\n7\n8\n");

        // A sane wrapper chain runs; an argv of nothing but `env` words is cut off cleanly
        // instead of recursing until the thread stack overflows.
        let shallow = format!("{}echo shallow", "env ".repeat(8));
        let r_shallow = crate::shell::run_command(&shallow, Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r_shallow.exit_code, 0, "{}", r_shallow.stderr);
        assert_eq!(r_shallow.stdout.trim(), "shallow");

        let deep = format!("{}echo deep", "env time ".repeat(MAX_NESTED_DISPATCH_DEPTH));
        let r_deep = crate::shell::run_command(&deep, Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(
            r_deep.exit_code, NESTED_DISPATCH_DEPTH_EXIT,
            "{}",
            r_deep.stderr
        );
        assert!(
            r_deep
                .stderr
                .contains("nested command depth exceeds maximum"),
            "{}",
            r_deep.stderr
        );
        assert!(!r_deep.stdout.contains("deep"), "{}", r_deep.stdout);
    }

    #[test]
    fn nested_dispatch_guard_counts_and_unwinds_per_thread() {
        assert_eq!(nested_dispatch_depth(), 0);
        let mut guards = Vec::new();
        for _ in 0..MAX_NESTED_DISPATCH_DEPTH {
            guards.push(NestedDispatchGuard::enter().expect("within the nesting bound"));
        }
        assert_eq!(nested_dispatch_depth(), MAX_NESTED_DISPATCH_DEPTH);
        assert!(NestedDispatchGuard::enter().is_none());
        // A worker thread starts from the depth it inherits, not from zero.
        let inherited = std::thread::spawn(|| {
            inherit_nested_dispatch_depth(MAX_NESTED_DISPATCH_DEPTH);
            NestedDispatchGuard::enter().is_none()
        })
        .join()
        .unwrap();
        assert!(inherited);
        drop(guards);
        assert_eq!(nested_dispatch_depth(), 0);
        assert!(NestedDispatchGuard::enter().is_some());
        assert_eq!(nested_dispatch_depth(), 0);
    }

    #[test]
    fn nested_truncation_reaches_the_stats_hint_exactly_once() {
        let ctx = test_exec_ctx();
        note_nested_truncation(&ctx, "cat", 0, 0);
        assert!(ctx.stats.meta.lock().hint.is_none());

        ctx.stats.meta.lock().hint = Some("3 hidden/ignored skipped".to_string());
        note_nested_truncation(&ctx, "cat", 5, 7);
        note_nested_truncation(&ctx, "cat", 9, 9);
        let hint = ctx.stats.meta.lock().hint.clone().unwrap();
        assert_eq!(
            hint,
            "3 hidden/ignored skipped · 'cat' output exceeded the 16 MiB capture cap (5 stdout / 7 stderr bytes dropped)"
        );
    }

    #[test]
    fn human_sizes_match_gnu_du() {
        // Expected values printed by GNU `du -h --apparent-size`.
        let cases = [
            (0, "0"),
            (100, "100"),
            (1_024, "1.0K"),
            (1_605, "1.6K"),
            (10_189, "10K"),
            (19_867, "20K"),
            (242_341, "237K"),
            (17_455_104, "17M"),
            (37_418_496, "36M"),
            (9_101_800_000, "8.5G"),
        ];
        for (bytes, text) in cases {
            assert_eq!(gnu_human_size(bytes), text, "{bytes}");
        }
    }

    #[tokio::test]
    async fn du_single_pass_totals_keep_depth_and_summary_labels() {
        let dir = ScratchDir::new("du_tree");
        let base = dir.path();
        fs::create_dir_all(base.join("a/deep")).unwrap();
        fs::create_dir_all(base.join("b")).unwrap();
        fs::write(base.join("a/deep/file"), [0; 1024]).unwrap();
        fs::write(base.join("a/file"), [0; 1]).unwrap();
        fs::write(base.join("file"), [0; 1024]).unwrap();
        let cwd = dir.cwd();
        for (cmd, expected) in [
            ("du .", "3\t.\n2\ta\n1\ta/deep\n0\tb\n"),
            ("du -d 1 .", "3\t.\n2\ta\n0\tb\n"),
            ("du -d 0 ./a", "2\ta\n"),
            ("du -s ./a b", "2\t./a\n0\tb\n"),
            ("du -sh .", "2.1K\t.\n"),
        ] {
            let r = crate::shell::run_command_with_root(cmd, Some(&cwd), None, Some(base))
                .await
                .unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(r.stdout, expected, "{cmd}");
        }
    }

    #[tokio::test]
    async fn du_reports_unreadable_subtree_keeps_partial_total_and_exits_1() {
        /// Restores the ACL and removes the tree even when an assertion below panics.
        struct DeniedDir {
            base: PathBuf,
            denied: PathBuf,
            acl_applied: bool,
        }
        impl DeniedDir {
            fn icacls(&self, args: &[&str]) -> bool {
                std::process::Command::new("icacls.exe")
                    .arg(&self.denied)
                    .args(args)
                    .output()
                    .is_ok_and(|o| o.status.success())
            }
        }
        impl Drop for DeniedDir {
            fn drop(&mut self) {
                if self.acl_applied {
                    let _ = self.icacls(&["/remove:d", "*S-1-1-0"]);
                }
                let _ = fs::remove_dir_all(&self.base);
            }
        }

        let base = std::env::temp_dir().join(format!("fastsh_bt_du_denied_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let base = crate::shell::canonicalize_clean(&base).unwrap_or(base);
        let mut guard = DeniedDir {
            denied: base.join("denied"),
            base,
            acl_applied: false,
        };
        fs::create_dir_all(&guard.denied).unwrap();
        fs::write(guard.base.join("readable"), [0; 1024]).unwrap();
        fs::write(guard.denied.join("hidden"), [0; 1024]).unwrap();
        // Deny "list folder" to Everyone; skip quietly where the volume has no ACLs.
        if !guard.icacls(&["/deny", "*S-1-1-0:(RD)"]) {
            return;
        }
        guard.acl_applied = true;

        let cwd = guard.base.to_string_lossy().into_owned();
        let summary = crate::shell::run_command("du -s .", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(summary.exit_code, 1, "{}", summary.stderr);
        assert_eq!(summary.stdout, "1\t.\n");
        assert!(summary.stderr.contains("denied"), "{}", summary.stderr);

        // Per-directory rows survive too: the unreadable directory is listed with what
        // could be counted (nothing) and the readable sibling keeps its size.
        let rows = crate::shell::run_command("du .", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(rows.exit_code, 1, "{}", rows.stderr);
        assert_eq!(rows.stdout, "1\t.\n0\tdenied\n");
        assert!(rows.stderr.starts_with("du: "), "{}", rows.stderr);
    }

    #[tokio::test]
    async fn awk_next_on_last_record_still_runs_end() {
        let r = crate::shell::run_command(
            "printf 'a\\nb\\na\\n' | awk '$1 ~ /^a$/ { n++; next } END { print n }'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(r.stdout, "2\n");
    }

    #[tokio::test]
    async fn awk_regex_class_backslash_escapes_parse() {
        let dir = ScratchDir::new("awk_class");
        fs::write(dir.path().join("f.txt"), "a.b\naxb\na]b\nadb\n").unwrap();
        let cwd = dir.cwd();
        for (cmd, expected) in [
            ("awk '/[\\.]/' f.txt", "a.b\n"),
            ("awk '/[d\\]]/' f.txt", "a]b\nadb\n"),
            ("awk '$0 ~ /a[\\/x]b/' f.txt", "axb\n"),
            // A class that starts with `]` still treats it as a member.
            ("awk '/a[]]b/' f.txt", "a]b\n"),
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(r.stdout, expected, "{cmd}");
        }
    }

    #[tokio::test]
    async fn awk_getline_forms_share_one_cursor_and_report_1_0_minus1() {
        let dir = ScratchDir::new("awk_getline");
        fs::write(dir.path().join("f1"), "l1 x\r\nl2\n").unwrap();
        let cwd = dir.cwd();
        for (cmd, expected) in [
            // Bare `getline` consumes the next main record: $0, NF, NR and FNR all move.
            (
                "printf 'a\\nb x\\nc\\nd\\n' | awk '{ getline; print NR \":\" FNR \":\" NF \":\" $0 }'",
                "2:2:2:b x\n4:4:1:d\n",
            ),
            // At end of input it returns 0 and leaves the record alone.
            (
                "printf 'a\\nb\\nc\\n' | awk '{ r = getline; print r \":\" $0 }'",
                "1:b\n0:c\n",
            ),
            // `getline var` moves NR/FNR but not $0/NF.
            (
                "printf 'a b\\nc\\nd\\n' | awk 'NR == 1 { r = getline x; print r, x, NR, NF, $0 }'",
                "1 c 2 2 a b\n",
            ),
            // `getline < file` sets $0/NF only (the CR of a CRLF record is dropped).
            (
                "awk 'BEGIN { r = getline < \"f1\"; print r, $0, NF, NR }'",
                "1 l1 x 2 0\n",
            ),
            // `getline var < file`: 1 per record, 0 at end, -1 for an unreadable file.
            (
                "awk 'BEGIN { while ((getline l < \"f1\") > 0) n++; print n, (getline l < \"f1\"), (getline l < \"nope\") }'",
                "2 0 -1\n",
            ),
            // The file operand binds tighter than `>`; a variable holds the name.
            (
                "awk -v f=f1 'BEGIN { while ((getline l < f) > 0) last = l; print last }'",
                "l2\n",
            ),
            // close() drops the reader, so the next getline starts over; closing twice is -1.
            (
                "awk 'BEGIN { getline a < \"f1\"; r1 = close(\"f1\"); getline b < \"f1\"; r2 = close(\"f1\"); print a \"|\" b, r1, r2, close(\"f1\") }'",
                "l1 x|l1 x 0 0 -1\n",
            ),
            // BEGIN-only programs read the main input lazily, only through getline.
            (
                "printf 'p\\nq\\n' | awk 'BEGIN { while ((getline line) > 0) n++; print n, NR }'",
                "2 2\n",
            ),
            // Records taken by getline are not replayed to the rules.
            (
                "printf '1\\n2\\n3\\n4\\n5\\n' | awk 'NR == 2 { getline; getline skipped } { print }'",
                "1\n3\n5\n",
            ),
            // Regex patterns see the record getline loaded, not the one the rule started on.
            (
                "printf 'keep\\ndrop\\n' | awk '{ getline } /drop/ { print \"saw \" $0 }'",
                "saw drop\n",
            ),
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(r.stdout, expected, "{cmd}");
        }

        // Main-input getline spans operands and restarts FNR per file.
        let r_multi = crate::shell::run_command(
            "awk 'FNR == 1 && NR == 1 { getline; getline; print FILENAME_UNSET NR \":\" FNR \":\" $0 }' f1 f1",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_multi.exit_code, 0, "{}", r_multi.stderr);
        assert_eq!(r_multi.stdout, "3:1:l1 x\n");
    }

    #[tokio::test]
    async fn awk_getline_from_file_respects_the_root_read_fence() {
        let dir = ScratchDir::new("awk_getline_root");
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(dir.path().join("outside.txt"), "secret\n").unwrap();
        fs::write(root.join("inside.txt"), "ok\n").unwrap();
        let cwd = root.to_string_lossy().into_owned();
        let r = crate::shell::run_command_with_root(
            "awk 'BEGIN { a = (getline x < \"../outside.txt\"); b = (getline y < \"inside.txt\"); print a, \"[\" x \"]\", b, y }'",
            Some(&cwd),
            None,
            Some(&root),
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(r.stdout, "-1 [] 1 ok\n");
        assert!(r.stderr.contains("blocked by --root"), "{}", r.stderr);
        assert!(!r.stdout.contains("secret") && !r.stderr.contains("secret"));
    }

    #[tokio::test]
    async fn awk_print_and_printf_redirects_write_files_and_keep_comparisons() {
        let dir = ScratchDir::new("awk_redirect");
        let base = dir.path();
        let cwd = dir.cwd();
        fs::write(base.join("trunc.txt"), "OLD\n").unwrap();
        fs::write(base.join("append.txt"), "x\n").unwrap();
        let read = |name: &str| fs::read_to_string(base.join(name)).unwrap();

        // `>` truncates once (when the file is opened); later writes to the same name append.
        let r = crate::shell::run_command(
            "awk 'BEGIN { print \"a\" > \"trunc.txt\"; print \"b\", \"c\" > \"trunc.txt\"; printf \"%s-%s\\n\", \"d\", \"e\" > \"trunc.txt\" }'",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert!(r.stdout.is_empty(), "{}", r.stdout);
        assert_eq!(read("trunc.txt"), "a\nb c\nd-e\n");

        // `>>` appends to what is already on disk, for print and printf alike.
        let r = crate::shell::run_command(
            "awk 'BEGIN { print \"y\" >> \"append.txt\"; printf(\"%d\\n\", 7) >> \"append.txt\" }'",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(read("append.txt"), "x\ny\n7\n");

        // After close(), `>` opens (and truncates) again; a closed file can be read back.
        let r = crate::shell::run_command(
            "awk 'BEGIN { print \"1\" > \"re.txt\"; close(\"re.txt\"); print \"2\" > \"re.txt\"; close(\"re.txt\"); getline v < \"re.txt\"; print v }'",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(r.stdout, "2\n");
        assert_eq!(read("re.txt"), "2\n");

        // Per-record redirect with a computed name, bare `print > file`, and fflush().
        let r = crate::shell::run_command(
            "printf 'k1 v1\\nk2 v2\\nk1 v3\\n' | awk '{ print > ($1 \".out\") } END { print fflush(), fflush(\"k1.out\"), fflush(\"never\") }'",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(r.stdout, "0 0 -1\n");
        assert_eq!(read("k1.out"), "k1 v1\nk1 v3\n");
        assert_eq!(read("k2.out"), "k2 v2\n");

        // A parenthesized `>` is still a comparison and creates no file.
        let r = crate::shell::run_command(
            "awk 'BEGIN { print (2 > 1), (1 > 2); x = 5; print (x > 3 ? \"big\" : \"small\") }'",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(r.stdout, "1 0\nbig\n");
        assert!(!base.join("1").exists() && !base.join("3").exists());

        // The null device discards; /dev/stdout and /dev/stderr are the command's own streams.
        let r = crate::shell::run_command(
            "awk 'BEGIN { print \"n\" > \"/dev/null\"; print \"first\"; print \"o\" > \"/dev/stdout\"; print \"e\" > \"/dev/stderr\"; printf \"%s\\n\", \"last\" }'",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(r.stdout, "first\no\nlast\n");
        assert_eq!(r.stderr, "e\n");
    }

    #[tokio::test]
    async fn awk_redirect_refuses_unsafe_targets_and_flushes_on_error_exit() {
        let dir = ScratchDir::new("awk_redirect_fence");
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("subdir")).unwrap();
        let cwd = root.to_string_lossy().into_owned();

        for (target, needle) in [
            ("../escape.txt", "blocked by --root"),
            ("data.txt:stream", "alternate data stream"),
            ("CON", "reserved device name"),
            ("COM1", "reserved device name"),
            ("COM\u{b9}.txt", "reserved device name"),
            ("subdir", "Is a directory"),
            ("newdir/", "Is a directory"),
            ("", "empty string"),
        ] {
            let cmd = format!("awk 'BEGIN {{ print \"x\" > \"{target}\"; print \"unreached\" }}'");
            let r = crate::shell::run_command_with_root(&cmd, Some(&cwd), None, Some(&root))
                .await
                .unwrap();
            assert_eq!(
                r.exit_code, 2,
                "{target}: stdout={} stderr={}",
                r.stdout, r.stderr
            );
            assert!(r.stderr.contains(needle), "{target}: {}", r.stderr);
            assert!(!r.stdout.contains("unreached"), "{target}: {}", r.stdout);
        }
        assert!(!dir.path().join("escape.txt").exists());
        assert!(!root.join("data.txt").exists());
        assert!(!root.join("newdir").exists());

        // Command pipes are not implemented: a clear message and exit 2, never a silent no-op.
        for cmd in [
            "awk 'BEGIN { print \"x\" | \"sort\" }'",
            "awk 'BEGIN { \"date\" | getline d; print d }'",
        ] {
            let r = crate::shell::run_command_with_root(cmd, Some(&cwd), None, Some(&root))
                .await
                .unwrap();
            assert_eq!(r.exit_code, 2, "{cmd}: {}", r.stderr);
            assert!(r.stderr.contains("command pipes"), "{cmd}: {}", r.stderr);
        }
        // `||` is still the logical OR.
        let r_or = crate::shell::run_command("awk 'BEGIN { print (0 || 3) }'", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r_or.stdout, "1\n", "{}", r_or.stderr);

        // Syntax errors around redirects fail at parse time.
        for cmd in [
            "awk 'BEGIN { print \"x\" > }'",
            "awk 'BEGIN { print \"x\" > \"a\" > \"b\" }'",
            "awk 'BEGIN { printf > \"a\" }'",
        ] {
            let r = crate::shell::run_command_with_root(cmd, Some(&cwd), None, Some(&root))
                .await
                .unwrap();
            assert_eq!(r.exit_code, 2, "{cmd}: {}", r.stderr);
        }
        assert!(!root.join("a").exists() && !root.join("b").exists());

        // A runtime error still flushes and closes what was redirected before it.
        let r_err = crate::shell::run_command_with_root(
            "awk 'BEGIN { print \"kept\" > \"kept.txt\"; $2000000 = 1; print \"lost\" > \"kept.txt\" }'",
            Some(&cwd),
            None,
            Some(&root),
        )
        .await
        .unwrap();
        assert_eq!(r_err.exit_code, 2, "{}", r_err.stderr);
        assert_eq!(fs::read_to_string(root.join("kept.txt")).unwrap(), "kept\n");

        // Without close(), too many distinct targets is a clean error, not handle exhaustion.
        let r_many = crate::shell::run_command_with_root(
            "awk 'BEGIN { for (i = 0; i < 300; i++) print i > (\"many\" i \".txt\") }'",
            Some(&cwd),
            None,
            Some(&root),
        )
        .await
        .unwrap();
        assert_eq!(r_many.exit_code, 2, "{}", r_many.stderr);
        assert!(
            r_many.stderr.contains("too many open output files"),
            "{}",
            r_many.stderr
        );
        let r_closed = crate::shell::run_command_with_root(
            "awk 'BEGIN { for (i = 0; i < 300; i++) { f = \"c\" i \".txt\"; print i > f; close(f) } print \"done\" }'",
            Some(&cwd),
            None,
            Some(&root),
        )
        .await
        .unwrap();
        assert_eq!(r_closed.exit_code, 0, "{}", r_closed.stderr);
        assert_eq!(fs::read_to_string(root.join("c299.txt")).unwrap(), "299\n");
    }

    #[test]
    fn awk_output_redirect_split_only_at_top_level() {
        let split = |src: &str| {
            let toks = tokenize_awk(src).unwrap();
            let (args, redirect) = split_awk_output_redirect(&toks).unwrap();
            (
                args.len(),
                redirect.map(|(append, target)| (append, target.len())),
            )
        };
        assert_eq!(split("a, b"), (3, None));
        assert_eq!(split("(a > b)"), (5, None));
        assert_eq!(split("arr[a > b]"), (6, None));
        assert_eq!(split("a >= b"), (3, None));
        assert_eq!(split("a > \"f\""), (1, Some((false, 1))));
        assert_eq!(split("a, b >> \"f\" \".txt\""), (3, Some((true, 2))));
        assert_eq!(split("> \"f\""), (0, Some((false, 1))));
        let toks = tokenize_awk("a >").unwrap();
        assert!(split_awk_output_redirect(&toks).is_err());

        let stmt = |src: &str| parse_awk_simple(&tokenize_awk(src).unwrap());
        assert!(
            matches!(stmt("print (a > b)"), Ok(AwkStmt::Print(ref exprs, None)) if exprs.len() == 1)
        );
        assert!(matches!(
            stmt("print a, b > \"f\""),
            Ok(AwkStmt::Print(ref exprs, Some(ref rd))) if exprs.len() == 2 && !rd.append
        ));
        assert!(matches!(
            stmt("printf \"%s\\n\", a >> \"f\""),
            Ok(AwkStmt::Printf(ref exprs, Some(ref rd))) if exprs.len() == 2 && rd.append
        ));
        assert!(
            matches!(stmt("print > \"f\""), Ok(AwkStmt::Print(ref exprs, Some(_))) if exprs.is_empty())
        );
    }

    #[tokio::test]
    async fn touch_and_tee_handle_device_targets_and_still_refuse_unsafe_ones() {
        let dir = ScratchDir::new("touch_tee");
        let base = dir.path();
        fs::create_dir_all(base.join("existing")).unwrap();
        let cwd = dir.cwd();

        for cmd in [
            "touch /dev/null",
            "touch NUL",
            "touch /dev/null new.txt",
            "touch existing/",
            "touch existing",
            "touch .",
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert!(r.stderr.is_empty(), "{cmd}: {}", r.stderr);
        }
        assert!(base.join("new.txt").is_file());
        assert!(!base.join("NUL").exists());

        for (cmd, needle) in [
            ("touch 'ads.txt:stream'", "alternate data stream"),
            ("touch CON", "reserved device name"),
            ("touch missing/", "No such file or directory"),
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 1, "{cmd}: {}", r.stderr);
            assert!(r.stderr.contains(needle), "{cmd}: {}", r.stderr);
        }
        assert!(!base.join("ads.txt").exists());
        let fenced = base.join("existing");
        let fenced_cwd = fenced.to_string_lossy().into_owned();
        let r_root = crate::shell::run_command_with_root(
            "touch ../escaped.txt",
            Some(&fenced_cwd),
            None,
            Some(&fenced),
        )
        .await
        .unwrap();
        assert_eq!(r_root.exit_code, 1, "{}", r_root.stderr);
        assert!(
            r_root.stderr.contains("blocked by --root"),
            "{}",
            r_root.stderr
        );
        assert!(!base.join("escaped.txt").exists());

        let r_out = crate::shell::run_command("echo hi | tee /dev/stdout", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r_out.exit_code, 0, "{}", r_out.stderr);
        assert_eq!(r_out.stdout, "hi\nhi\n");

        let r_err =
            crate::shell::run_command("echo hi | tee /dev/stderr copy.txt", Some(&cwd), None)
                .await
                .unwrap();
        assert_eq!(r_err.exit_code, 0, "{}", r_err.stderr);
        assert_eq!(r_err.stdout, "hi\n");
        assert_eq!(r_err.stderr, "hi\n");
        assert_eq!(fs::read_to_string(base.join("copy.txt")).unwrap(), "hi\n");

        let r_null = crate::shell::run_command("echo hi | tee /dev/null", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r_null.exit_code, 0, "{}", r_null.stderr);
        assert_eq!(r_null.stdout, "hi\n");

        for (cmd, needle) in [
            ("echo hi | tee existing/", "Is a directory"),
            ("echo hi | tee existing", "Is a directory"),
            ("echo hi | tee 'ads.txt:stream'", "alternate data stream"),
            ("echo hi | tee COM1", "reserved device name"),
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 1, "{cmd}: {}", r.stderr);
            assert!(r.stderr.contains(needle), "{cmd}: {}", r.stderr);
            assert_eq!(r.stdout, "hi\n", "{cmd}");
        }
    }

    #[tokio::test]
    async fn cut_and_nl_preserve_mixed_crlf_and_lf_line_endings() {
        let dir = ScratchDir::new("cut_nl_crlf");
        let file = dir.path().join("mixed.txt");
        fs::write(&file, b"a:1\r\nb:2\nc:3\r\nd:4\n").unwrap();
        let cwd = dir.path().to_string_lossy().into_owned();

        let r_cut = crate::shell::run_command("cut -d: -f1 mixed.txt", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r_cut.exit_code, 0, "stderr={}", r_cut.stderr);
        assert_eq!(r_cut.stdout, "a\r\nb\nc\r\nd\n");

        let r_nl = crate::shell::run_command("nl -w1 -s':' mixed.txt", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r_nl.exit_code, 0, "stderr={}", r_nl.stderr);
        assert_eq!(r_nl.stdout, "1:a:1\r\n2:b:2\n3:c:3\r\n4:d:4\n");
    }

    /// What Git for Windows' gawk printed and returned for each command, recorded from the real
    /// program. The built-in must run every one itself and agree byte for byte.
    const AWK_RECORDED: &[(&str, i32, &str)] = &[
        ("awk '{print $1, $3}' f", 0, "alice NY\nbob LA\ncarol NY\ndave SF\n"),
        ("awk '{print $5 == 0, $5 == \"\", ($5 < 1), $5 + 0}' w", 0, "0 1 1 0\n0 1 1 0\n0 1 1 0\n0 1 1 0\n0 1 1 0\n0 1 1 0\n"),
        ("awk 'BEGIN{print (u == 0), (u == \"\"), -u, u \"|\"}' f", 0, "1 1 0 |\n"),
        ("awk 'BEGIN{print 1/3, 100/7, 1e6, 1e16, 2^53, -2^70, 0.1+0.2, 1234567.8, 1e-7}' f", 0, "0.333333 14.2857 1000000 10000000000000000 9007199254740992 -1180591620717411303424 0.3 1.23457e+06 1e-07\n"),
        ("awk 'BEGIN{print sqrt(160), exp(1), log(10), sin(1), cos(1), atan2(1,1), log(0), exp(1000)}' f", 0, "12.6491 2.71828 2.30259 0.841471 0.540302 0.785398 -inf +inf\n"),
        ("awk 'BEGIN{print sqrt(-1), log(-2)}' f", 0, "-nan -nan\n"),
        ("awk 'BEGIN{x=exp(1000); print x-x, x*0, x%2, -log(-1); x-=x; print x}' f", 0, "-nan -nan -nan +nan\n-nan\n"),
        ("awk '{s+=$4} END{print s, s/NR; printf \"%.2f|%d|%i|%s\\n\", s, s, s, s/NR}' f", 0, "4110.75 1027.69\n4110.75|4110|4110|1027.69\n"),
        ("awk '{printf \"%-6s|%5d|%08.3f|%+d|%x|%X|%o|%e\\n\", $1, $2, $4, $2, $2, $2, $2, $4}' f", 0, "alice |   30|1200.500|+30|1e|1E|36|1.200500e+03\nbob   |   25|0900.000|+25|19|19|31|9.000000e+02\ncarol |   35|2000.250|+35|23|23|43|2.000250e+03\ndave  |   40|0010.000|+40|28|28|50|1.000000e+01\n"),
        ("awk 'BEGIN{printf \"%c%c|%c|\\n\", \"hello\", 233, 65}' f", 0, "hé|A|\n"),
        ("awk 'BEGIN{printf \"%d|%.2f|%s|%d\\n\", exp(1000), exp(1000), exp(1000), 1e22}' f", 0, "+inf|+inf|+inf|10000000000000000000000\n"),
        ("awk 'BEGIN{printf \"%*d|%-*s|%.*f\\n\", 5, 42, 4, \"a\", 2, 3.14159}' f", 0, "   42|a   |3.14\n"),
        ("awk 'BEGIN{x=sprintf(\"%03d-%s\", 7, \"z\"); print x, length(x)}' f", 0, "007-z 5\n"),
        ("awk 'BEGIN{printf \"%.*c:%s|%*.*c:%s\\n\", 2, 65, \"end\", 4, 2, 65, \"end\"}' f", 0, "A:end|   A:end\n"),
        ("awk 'BEGIN{printf \"%.*d:%s\\n\", 2, 1e30, \"end\"}' f", 0, "1000000000000000019884624838656:end\n"),
        ("awk 'BEGIN{print tolower(\"ⅠİⒶ\"), toupper(\"ⅰⓐ\")}' f", 0, "ⅠiⒶ ⅰⓐ\n"),
        ("awk '{print $1+0, ($1 ? \"t\" : \"f\"), ($1 == 0), ($1 == \"1e2\")}' w", 0, "10 t 0 0\n3 t 0 0\n-1 t 0 0\n100 t 0 1\n0 t 0 0\n0.5 t 0 0\n"),
        ("awk '{print ($2 < 100), ($2 < \"100\"), ($2 == \"30\"), ($2 == 30.0)}' f", 0, "1 0 1 1\n1 0 0 0\n1 0 0 0\n1 0 0 0\n"),
        ("awk '{$2 = $2 + 1; print}' f", 0, "alice 31 NY 1200.5\nbob 26 LA 900\ncarol 36 NY 2000.25\ndave 41 SF 10\n"),
        ("awk '{$6 = \"new\"; print; print NF}' f", 0, "alice 30 NY 1200.5  new\n6\nbob 25 LA 900  new\n6\ncarol 35 NY 2000.25  new\n6\ndave 40 SF 10  new\n6\n"),
        ("awk '{NF = 2; print; NF += 2; print $0 \"|\"}' f", 0, "alice 30\nalice 30  |\nbob 25\nbob 25  |\ncarol 35\ncarol 35  |\ndave 40\ndave 40  |\n"),
        ("awk 'BEGIN{OFS=\"-\"} {$1=$1; print}' w", 0, "10-9\n3-4\n-1-+2\n1e2-100\n0x10-16\n.5-5.\n"),
        ("awk 'BEGIN{OFS=\":\"; x=\"p q\"; $0=x; print NF, $2; $3=\"r\"; print; NF=1; print}' f", 0, "2:q\np:q:r\np\n"),
        ("awk 'BEGIN{ORS=\";\"} {print $1}' f", 0, "alice;bob;carol;dave;"),
        ("awk -v ORS='|' -v OFS='\\t' '{print $1, $2}' f", 0, "alice\t30|bob\t25|carol\t35|dave\t40|"),
        ("awk 'BEGIN{RS=\";\"} {print NR \"<\" $0 \">\" NF}' crlf", 0, "1<a>1\n2<b\nc>2\n3<d\n>1\n"),
        ("awk 'BEGIN{RS=\",\"; ORS=\"|\"} 1' csv", 0, "name|qty|price\napple|3|0.5\npear|10|1.25\n|0|\n|"),
        ("awk -v RS=e '{print NF, $1}' g", 0, "3 bob\n3 d\n1 z\n"),
        ("awk -F, '{print NF, $2}' csv", 0, "3 qty\n3 3\n3 10\n3 0\n"),
        ("awk -F '\\t' '{print NF, $2}' w", 0, "1 \n2 4  \n1 \n1 \n1 \n1 \n"),
        ("awk -F ' ' '{print NF, $1}' w", 0, "2 10\n2 3\n2 -1\n2 1e2\n2 0x10\n2 .5\n"),
        ("awk -F '[|+]' '{print NF, $2}' re", 0, "1 \n1 \n1 \n1 \n2 1\n"),
        ("awk -F . '{print NF, $1}' re", 0, "2 a\n1 axb\n1 [x]\n1 ^y\n1 1+1\n"),
        ("awk -v FS=, '{print NF, $2}' csv", 0, "3 qty\n3 3\n3 10\n3 0\n"),
        ("awk 'BEGIN{FS=\"[,;]\"} {print NF}' csv", 0, "3\n3\n3\n3\n"),
        ("awk '{print length, length($1), length()}' f", 0, "18 5 18\n13 3 13\n19 5 19\n13 4 13\n"),
        ("awk 'length > 12' f", 0, "alice 30 NY 1200.5\nbob 25 LA 900\ncarol 35 NY 2000.25\ndave 40 SF 10\n"),
        ("awk '{seen[$3]++} END{print length(seen), length(never)}' f", 0, "3 0\n"),
        ("awk 'BEGIN{ if (a[\"x\"] == \"\") n = 1; print length(a), (\"x\" in a), n }' f", 0, "1 1 1\n"),
        ("awk 'END{print FILENAME, NR, FNR, NF, $0}' f", 0, "f 4 4 4 dave 40 SF 10\n"),
        ("awk 'BEGIN{print FILENAME \"|\" RSTART \"|\" RLENGTH + 0}' f", 0, "|0|0\n"),
        ("awk 'BEGIN{print match(\"foobar\", /o+/), RSTART, RLENGTH; print match(\"x\", /z/), RSTART, RLENGTH}' f", 0, "2 2 2\n0 0 -1\n"),
        ("awk '{ if (match($0, /[0-9]+\\.[0-9]+/)) print substr($0, RSTART, RLENGTH) }' f", 0, "1200.5\n2000.25\n"),
        ("awk 'BEGIN{print substr(\"hello\",0,2), substr(\"hello\",-1,4), substr(\"hello\",9), substr(\"hello\",1.5,1.5) \"|\"}' f", 0, "he hell  h|\n"),
        ("awk '{print toupper($1), tolower($3), substr($1,2,3), index($0,\"N\")}' f", 0, "ALICE ny lic 10\nBOB la ob 0\nCAROL ny aro 10\nDAVE sf ave 0\n"),
        ("awk 'BEGIN{n=split(\"a:b::c\", x, \":\"); print n, x[1], x[3] \"|\", x[4]; print split(\"  a  b \", y), y[1]}' f", 0, "4 a | c\n2 a\n"),
        ("awk 'BEGIN{s=\"aaa\"; print sub(/a/, \"b\", s), s; print gsub(/a/, \"[&]\", s), s}' f", 0, "1 baa\n2 b[a][a]\n"),
        ("awk '{$1=\"a b\"; sub(/zz/,\"\"); print NF, $0; gsub(/qq/, \"x\", $2); print NF}' f", 0, "4 a b 30 NY 1200.5\n4\n4 a b 25 LA 900\n4\n4 a b 35 NY 2000.25\n4\n4 a b 40 SF 10\n4\n"),
        ("awk 'BEGIN{s=\"abc\"; gsub(/x*/, \"-\", s); print s; s=\"abc\"; gsub(/b*/, \"-\", s); print s}' f", 0, "-a-b-c-\n-a-c-\n"),
        ("awk 'BEGIN{x=\"a\\nb\"; print (x ~ /a.b/), (x ~ /a$/), (x ~ /^b/)}' f", 0, "1 0 0\n"),
        ("awk '$0 ~ \"a\\\\.b\" {print \"dot\", $0} /[\\]]/ {print \"br\"}' re", 0, "dot a.b\nbr\n"),
        ("awk '/a\\.b/ || /^\\[x\\]$/ || /\\^y/ || /1\\+1/' re", 0, "a.b\n[x]\n^y\n1+1\n"),
        ("awk '{gsub(/[[:space:]]+/, \"_\"); print}' w", 0, "10_9\n_3_4_\n-1_+2\n1e2_100\n0x10_16\n.5_5.\n"),
        ("awk '!seen[$3]++ {print $3}' f", 0, "NY\nLA\nSF\n"),
        ("awk '{a[NR]=$0} END{for(i=NR;i>0;i--) print a[i]}' f", 0, "dave 40 SF 10\ncarol 35 NY 2000.25\nbob 25 LA 900\nalice 30 NY 1200.5\n"),
        ("awk 'NR==FNR{a[$1]; next} {print}' g", 0, ""),
        ("awk '/bob/,/carol/ {n++} END{print n}' f", 0, "2\n"),
        ("awk '$2 > 26 &&\n$2 < 40 ||\n$1 == \"dave\" { print $1 }' f", 0, "alice\ncarol\ndave\n"),
        ("awk 'BEGIN{i=0; while (i<5) { i++; if (i==2) continue; if (i==4) break; print i } }' f", 0, "1\n3\n"),
        ("awk '{exit 3} END{exit}' f", 3, ""),
        ("awk 'BEGIN{exit 2} END{print \"end\"}' f", 2, "end\n"),
        ("awk '{print $(NF-9)}' f", 2, ""),
        ("awk 'BEGIN{ a = b = 5; a += b += 2; print a, b; print -2^2, !0 + 1, 2^-1, 2^3^2, -7 % 3 }' f", 0, "12 7\n-4 2 0.5 512 -1\n"),
        ("awk 'BEGIN{print 1/0}' f", 2, ""),
        ("awk 'BEGIN{ x[1,\"a\"] = 2; if ((1,\"a\") in x) print \"yes\"; delete x[1,\"a\"]; print length(x) }' f", 0, "yes\n0\n"),
        ("awk '{print} END{print NR}' empty", 0, "0\n"),
        ("awk 'BEGIN{print tolower(\"\u{130}\u{3a3}A\") \"\\303\\251\"}' f", 0, "i\u{3c3}a\u{e9}\n"),
        ("awk 'BEGIN{printf \"%5000s|\", \"x\"}' f | wc -c", 0, "5001\n"),
    ];

    #[tokio::test]
    async fn awk_native_results_match_recorded_gawk() {
        let dir = std::env::temp_dir().join(format!("fastsh_awk_table_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("f"),
            "alice 30 NY 1200.5\nbob 25 LA 900\ncarol 35 NY 2000.25\ndave 40 SF 10\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("w"),
            "10 9\n  3\t4  \n-1 +2\n1e2 100\n0x10 16\n.5 5.\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("csv"),
            "name,qty,price\napple,3,0.5\npear,10,1.25\n,0,\n",
        )
        .unwrap();
        std::fs::write(dir.join("re"), "a.b\naxb\n[x]\n^y\n1+1\n").unwrap();
        std::fs::write(dir.join("g"), "bob x\nzed y\nalice z\n").unwrap();
        std::fs::write(dir.join("crlf"), "a;b\r\nc;d\r\n").unwrap();
        std::fs::write(dir.join("empty"), "").unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        let mut wrong = Vec::new();
        for (cmd, code, stdout) in AWK_RECORDED {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            if r.stderr.contains("falling back") {
                wrong.push(format!("{cmd}: handed over"));
            } else if (r.exit_code, r.stdout.as_str()) != (*code, *stdout) {
                wrong.push(format!(
                    "{cmd}: exit {} {:?}, gawk {code} {stdout:?}",
                    r.exit_code, r.stdout
                ));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn awk_hands_over_what_it_does_not_run_like_gawk() {
        let programs = [
            "function f(){return 1} BEGIN{print f()}",
            "{for (k in a) print k}",
            "{getline; print}",
            "BEGIN{\"date\" | getline d; print d}",
            "{print | \"sort\"}",
            "BEGIN{system(\"echo\")}",
            "BEGIN{print rand()}",
            "BEGIN{srand(1)}",
            "BEGIN{print gensub(/a/,\"b\",\"g\",\"a\")}",
            "BEGIN{print strftime()}",
            "BEGIN{print systime()}",
            "BEGIN{print ENVIRON[\"HOME\"]}",
            "BEGIN{print ARGC}",
            "BEGIN{print ARGV[0]}",
            "BEGIN{OFMT=\"%.2f\"; print 1.234}",
            "BEGIN{CONVFMT=\"%.2f\"}",
            "BEGIN{IGNORECASE=1} /a/",
            "BEGIN{RS=\"\"} {print}",
            "BEGIN{RS=\"ab\"} {print}",
            "BEGIN{FS=\"\"} {print NF}",
            "{FS=$1} {print NF}",
            "{print RT}",
            "BEGIN{print PROCINFO[\"pid\"]}",
            "BEGIN{FIELDWIDTHS=\"1 2\"} {print $1}",
            "BEGIN{SYMTAB[\"x\"]=1}",
            "BEGIN{do { } while (0)}",
            "BEGIN{switch (1) { case 1: break }}",
            "{nextfile}",
            "BEGINFILE{print}",
            "ENDFILE{print}",
            "BEGIN{close(\"x\")}",
            "BEGIN{fflush()}",
            "BEGIN{printf \"%g\\n\", 1}",
            "BEGIN{printf \"%s\"}",
            "BEGIN{printf \"% e\", 1.5}",
            "BEGIN{printf \"%#.0f\", 1}",
            "BEGIN{printf \"%#.0o\", 0}",
            "BEGIN{printf \"%.5000f\", 1}",
            "BEGIN{printf \"%2000000s\", 1}",
            "BEGIN{printf \"%s\", \"\\777\"}",
            "BEGIN{if (0 ~ /\"/) print 0; print \"\\777\"}",
            "BEGIN{print \"\\777\"} # a \" in a comment",
            "BEGIN{print \"a\\377\"}",
            "BEGIN{print \"\\xe9\"}",
            "BEGIN{f=\"%d\"; printf f, 1}",
            "BEGIN{print sprintf(\"%'d\", 1)}",
            "BEGIN{re=\"a\"; if (\"a\" ~ re) print}",
            "BEGIN{re=\"a\"; gsub(re, \"b\")}",
            "BEGIN{gsub(/a|ab/, \"x\")}",
            "/\\bx/",
            "/[\\d]/",
            "/\\y/",
            "BEGIN{gsub(/a/, \"\\\\1\")}",
            "BEGIN{split(\"abc\", a, \"\")}",
            "BEGIN{print substr(\"a\")}",
            "BEGIN{print match(\"a\", /a/, m)}",
            "BEGIN{print log}",
            "BEGIN{print toupper}",
            "BEGIN{print and(1,2)}",
            "BEGIN{print strtonum(\"0x1\")}",
            "BEGIN{print isarray(a)}",
            "BEGIN{x=1; x[1]=2}",
            "BEGIN{print 0x10}",
            "BEGIN{print 010}",
            "BEGIN{NR=5; print NR}",
            "BEGIN{FILENAME=\"a\"}",
            "BEGIN{next}",
            "BEGIN{print 2**3}",
            "BEGIN{ \"unterminated }",
            "BEGIN{print (1}",
            "{",
            "@include \"x\"",
        ];
        let command_lines: &[&[&str]] = &[
            &["-f", "p.awk"],
            &["{print}", "x=1"],
            &["-v", "OFMT=%d", "{print}"],
            &["-v", "IGNORECASE=1", "{print}"],
            &["-v", "bad", "{print}"],
            &["-F", "", "{print}"],
            &["-F", "t", "{print}"],
            &["--posix", "{print}"],
            &["-W", "version", "{print}"],
        ];
        let kept: Vec<String> = programs
            .iter()
            .map(|p| vec![p.to_string()])
            .chain(
                command_lines
                    .iter()
                    .map(|c| c.iter().map(|a| a.to_string()).collect()),
            )
            .filter(|args| awk_needs_real(args).is_none())
            .map(|args| args.join(" "))
            .collect();
        assert!(kept.is_empty(), "run natively: {kept:#?}");
    }

    #[tokio::test]
    async fn awk_without_a_host_awk_refuses_what_it_cannot_run_and_writes_nothing() {
        let dir = std::env::temp_dir().join(format!("fastsh_awk_fenced_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        let cmd = "awk 'BEGIN { print \"a\"; print \"b\" > \"out.txt\"; system(\"echo c\") }'";
        let r = crate::shell::run_command_with_root(cmd, Some(&cwd), None, Some(&dir))
            .await
            .unwrap();
        let wrote = dir.join("out.txt").exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((r.exit_code, r.stdout.as_str()), (2, ""), "{}", r.stderr);
        assert!(r.stderr.contains("no other awk is available"), "{}", r.stderr);
        assert!(!wrote);
    }
}
