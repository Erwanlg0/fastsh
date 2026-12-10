use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::digest::{self, JumpHint};
use crate::shell::{BatchJob, BatchOutput, RunOutput, SourceRef};
use crate::web;

pub const DEFAULT_RUN_MAX_OUTPUT_BYTES: usize = 16_384;
pub const DEFAULT_BATCH_MAX_OUTPUT_BYTES: usize = 8_800;
const MAX_CMD_HEADER_CHARS: usize = 72;
const COMPACT_CMD_HEADER_CHARS: usize = 28;
const OVERFLOW_RETENTION_SECS: u64 = 6 * 3600;
const OVERFLOW_MAX_FILES: usize = 256;
const MAX_ANSI_STRING_SEQ_BYTES: usize = 4096;
const MAX_CSI_SEQ_BYTES: usize = 256;

static OVERFLOW_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn configured_max_output_bytes(default_bytes: usize) -> usize {
    std::env::var("FASTSH_MAX_OUTPUT_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(default_bytes)
}

fn is_fastsh_overflow_filename(name: &str) -> bool {
    let Some(stem) = name
        .strip_prefix("fastsh-out-")
        .and_then(|rest| rest.strip_suffix(".txt"))
    else {
        return false;
    };
    let mut parts = stem.split('-');
    let (Some(pid), Some(ms), Some(seq), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [pid, ms, seq]
        .into_iter()
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

fn gc_overflow_files_in_dir(dir: &std::path::Path, max_age_secs: u64, max_files: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    let max_age = Duration::from_secs(max_age_secs);
    let mut kept: Vec<(SystemTime, PathBuf)> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_fastsh_overflow_filename(name_str) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        let expired = now
            .duration_since(modified)
            .is_ok_and(|age| age > max_age);
        if expired {
            let _ = std::fs::remove_file(&path);
        } else {
            kept.push((modified, path));
        }
    }

    if kept.len() > max_files {
        kept.sort_by_key(|(mtime, _)| *mtime);
        let excess = kept.len() - max_files;
        for (_, path) in kept.into_iter().take(excess) {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub fn save_overflow_file(text: &str) -> Result<PathBuf, std::io::Error> {
    let temp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    let peek = OVERFLOW_SEQ.load(Ordering::Relaxed);
    if peek == 1 || peek.is_multiple_of(32) {
        gc_overflow_files_in_dir(&temp_dir, OVERFLOW_RETENTION_SECS, OVERFLOW_MAX_FILES);
    }

    let mut last_err = None;
    for _ in 0..8 {
        let seq = OVERFLOW_SEQ.fetch_add(1, Ordering::Relaxed);
        let save_path = temp_dir.join(format!("fastsh-out-{pid}-{ms}-{seq}.txt"));
        match OpenOptions::new().write(true).create_new(true).open(&save_path) {
            Ok(mut f) => {
                f.write_all(text.as_bytes())?;
                f.flush()?;
                return Ok(save_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to create unique overflow file",
        )
    }))
}

/// Strips ANSI/VT CSI, OSC, DCS, APC, PM, SOS, and ISO-2022 escape sequences while preserving plain UTF-8 text.
pub fn strip_ansi(input: &str) -> String {
    if !input.as_bytes().contains(&0x1b) {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 >= bytes.len() {
                break;
            }
            match bytes[i + 1] {
                b'[' => {
                    // CSI: ESC [ (params 0x30..=0x3f)* (inter 0x20..=0x2f)* (final 0x40..=0x7e)
                    let scan_end = i.saturating_add(2 + MAX_CSI_SEQ_BYTES).min(bytes.len());
                    let mut j = i + 2;
                    while j < scan_end && (0x20..=0x3f).contains(&bytes[j]) {
                        j += 1;
                    }
                    if j < scan_end && (0x40..=0x7e).contains(&bytes[j]) {
                        i = j + 1;
                    } else if j >= bytes.len() {
                        i = bytes.len();
                    } else {
                        i += 2;
                    }
                }
                b']' | b'P' | b'_' | b'^' | b'X' => {
                    // String-terminated control sequences: OSC (]), DCS (P), APC (_), PM (^), SOS (X).
                    // Bounded scan stops on BEL (0x07), ST (ESC \), or `\n` (preserving `\n`).
                    let scan_end = i
                        .saturating_add(2 + MAX_ANSI_STRING_SEQ_BYTES)
                        .min(bytes.len());
                    let mut j = i + 2;
                    let mut closed = false;
                    while j < scan_end {
                        if bytes[j] == 0x07 {
                            j += 1;
                            closed = true;
                            break;
                        }
                        if bytes[j] == 0x1b && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                            j += 2;
                            closed = true;
                            break;
                        }
                        if bytes[j] == b'\n' {
                            closed = true;
                            break;
                        }
                        j += 1;
                    }
                    if closed {
                        i = j;
                    } else if j >= bytes.len() {
                        i = bytes.len();
                    } else {
                        i += 2;
                    }
                }
                _ => {
                    let b1 = bytes[i + 1];
                    if (0x20..=0x2f).contains(&b1) {
                        // ECMA-48 intermediate bytes (e.g. `ESC ( B` ISO-2022 charset switch) + final byte
                        let scan_end = i.saturating_add(2 + MAX_CSI_SEQ_BYTES).min(bytes.len());
                        let mut j = i + 2;
                        while j < scan_end && (0x20..=0x2f).contains(&bytes[j]) {
                            j += 1;
                        }
                        if j < scan_end && (0x30..=0x7e).contains(&bytes[j]) {
                            i = j + 1;
                        } else if j >= bytes.len() {
                            i = bytes.len();
                        } else {
                            i += 2;
                        }
                    } else if (0x30..=0x7e).contains(&b1) {
                        i += 2;
                    } else {
                        // Do not eat lead byte of a following UTF-8 char or control sequence.
                        i += 1;
                    }
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SignalLevel {
    None,
    Warning,
    Error,
}

fn is_ident_word_boundary(raw_bytes: &[u8], lower_bytes: &[u8], pos: usize, end: usize) -> bool {
    let left_ok = pos == 0
        || (!lower_bytes[pos - 1].is_ascii_alphanumeric() && lower_bytes[pos - 1] != b'_')
        || (raw_bytes[pos].is_ascii_uppercase() && raw_bytes[pos - 1].is_ascii_lowercase());
    let right_ok = end >= lower_bytes.len()
        || (!lower_bytes[end].is_ascii_alphanumeric() && lower_bytes[end] != b'_');
    left_ok && right_ok
}

fn has_signal_word(trimmed: &str, lower: &str, kw: &str, suffixes: &[&str]) -> bool {
    let raw_bytes = trimmed.as_bytes();
    let lower_bytes = lower.as_bytes();
    if raw_bytes.len() != lower_bytes.len() {
        return lower.contains(kw);
    }
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(kw) {
        let pos = start + rel;
        let base_end = pos + kw.len();
        for suf in suffixes {
            if lower[base_end..].starts_with(suf) {
                let end = base_end + suf.len();
                if is_ident_word_boundary(raw_bytes, lower_bytes, pos, end) {
                    return true;
                }
            }
        }
        start = pos + 1;
    }
    false
}

fn contains_keyword_outside_zero_count(trimmed: &str, lower: &str, kw: &str, allow_plural_s: bool) -> bool {
    let raw_bytes = trimmed.as_bytes();
    let bytes = lower.as_bytes();
    let same_len = raw_bytes.len() == bytes.len();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(kw) {
        let pos = start + rel;
        let mut after = pos + kw.len();
        if allow_plural_s && bytes.get(after) == Some(&b's') {
            after += 1;
        }
        if same_len && !is_ident_word_boundary(raw_bytes, bytes, pos, after) {
            start = pos + 1;
            continue;
        }

        // Ignore `<standalone '0'> <kw>` (e.g. "0 failed", "0 errors") while keeping "10 failed".
        let mut preceded_by_zero = false;
        let mut p = pos;
        while p > 0 && (bytes[p - 1] == b' ' || bytes[p - 1] == b'\t') {
            p -= 1;
        }
        if p > 0 && bytes[p - 1] == b'0' {
            let before_zero_is_boundary = p < 2 || !bytes[p - 2].is_ascii_alphanumeric();
            if before_zero_is_boundary {
                preceded_by_zero = true;
            }
        }

        // Ignore `<kw>[s][:|=] <standalone '0'>` (e.g. "Errors: 0", "failed: 0").
        let mut followed_by_zero = false;
        let mut q = pos + kw.len();
        if q < bytes.len() && bytes[q] == b's' {
            q += 1;
        }
        if q < bytes.len() && (bytes[q] == b':' || bytes[q] == b'=') {
            q += 1;
            while q < bytes.len() && (bytes[q] == b' ' || bytes[q] == b'\t') {
                q += 1;
            }
            if q < bytes.len() && bytes[q] == b'0' {
                let after_zero_is_boundary =
                    q + 1 >= bytes.len() || !bytes[q + 1].is_ascii_alphanumeric();
                if after_zero_is_boundary {
                    followed_by_zero = true;
                }
            }
        }

        if !preceded_by_zero && !followed_by_zero {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn contains_cjk_error_outside_zero(trimmed: &str, kw: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = trimmed[start..].find(kw) {
        let pos = start + rel;
        let before = trimmed[..pos].trim_end();
        let zero_prefixed = before
            .strip_suffix('0')
            .is_some_and(|rest| rest.chars().next_back().is_none_or(|c| !c.is_ascii_alphanumeric()))
            || before
                .strip_suffix("0个")
                .is_some_and(|rest| {
                    rest.chars().next_back().is_none_or(|c| !c.is_ascii_alphanumeric())
                })
            || before.ends_with('无')
            || before.ends_with("没有");
        if !zero_prefixed {
            return true;
        }
        start = pos + kw.len();
    }
    false
}

fn is_build_chatter_shape(trimmed: &str, lower: &str) -> bool {
    let prefix_match = trimmed.starts_with("Compiling ")
        || trimmed.starts_with("Downloading ")
        || trimmed.starts_with("Downloaded ")
        || trimmed.starts_with("Updating ")
        || trimmed.starts_with("Blocking waiting for file lock")
        || trimmed.starts_with("Locking ")
        || trimmed.starts_with("Fresh ")
        || trimmed.starts_with("Checking ");
    prefix_match
        && !lower.contains("error:")
        && !lower.contains("error[")
        && !contains_keyword_outside_zero_count(trimmed, lower, "failed", false)
        && !has_signal_word(trimmed, lower, "fatal", &[""])
        && !has_signal_word(trimmed, lower, "panic", &["", "s", "ked", "king"])
        && !lower.contains("warning:")
}

fn is_passing_test_shape(trimmed: &str, lower: &str) -> bool {
    let pass_shape = (trimmed.starts_with("test ") && trimmed.ends_with("... ok"))
        || trimmed.starts_with("PASS ")
        || trimmed.starts_with("PASSED ")
        || trimmed.ends_with(" PASSED")
        || (trimmed.contains(" PASSED [") && trimmed.ends_with("%]"))
        || trimmed.starts_with("--- PASS")
        || (trimmed.starts_with("ok  ") && trimmed.contains('\t'))
        || trimmed.starts_with("✓ ");
    pass_shape
        && !contains_keyword_outside_zero_count(trimmed, lower, "failed", false)
        && !has_signal_word(trimmed, lower, "panic", &["", "s", "ked", "king"])
        && !lower.contains("error:")
        && !has_signal_word(trimmed, lower, "traceback", &[""])
        && !has_signal_word(trimmed, lower, "assertion", &["", "s"])
}

pub(crate) fn classify_signal_line_lower(trimmed: &str, lower: &str) -> SignalLevel {
    if is_build_chatter_shape(trimmed, lower) || is_passing_test_shape(trimmed, lower) {
        return SignalLevel::None;
    }

    let starts_hard = lower.starts_with("error")
        || lower.starts_with("fatal")
        || lower.starts_with("panic")
        || lower.starts_with("fail")
        || trimmed.starts_with("--- FAIL:")
        || trimmed.starts_with("--- FAIL ")
        || trimmed.starts_with("● ")
        || trimmed.starts_with("× ")
        || trimmed.starts_with("✕ ");
    let explicit_warning_prefix = !starts_hard
        && !lower.contains("fatal error")
        && !lower.contains(": error:")
        && !lower.contains("error[")
        && (lower.starts_with("warning:")
            || lower.starts_with("warning[")
            || lower.starts_with("warn:")
            || lower.starts_with("warn ")
            || lower.starts_with("[warn")
            || lower.contains(": warning:")
            || lower.contains(": warning ")
            || lower.contains("] warn")
            || trimmed.starts_with("警告")
            || trimmed.starts_with("[警告"));
    if explicit_warning_prefix {
        return SignalLevel::Warning;
    }

    let has_exit_err = (lower.contains(" exit ")
        || lower.contains("exit code")
        || lower.contains("exit status"))
        && !lower.contains("exit code 0")
        && !lower.contains("exit code: 0")
        && !lower.contains("exit status 0")
        && !lower.contains("exit status: 0");

    let is_hard = contains_keyword_outside_zero_count(trimmed, lower, "error", true)
        || contains_keyword_outside_zero_count(trimmed, lower, "failed", false)
        || contains_keyword_outside_zero_count(trimmed, lower, "failure", true)
        || has_signal_word(trimmed, lower, "panic", &["", "s", "ked", "king"])
        || has_signal_word(trimmed, lower, "traceback", &[""])
        || has_signal_word(trimmed, lower, "assertion", &["", "s"])
        || has_signal_word(trimmed, lower, "exception", &["", "s"])
        || has_signal_word(trimmed, lower, "fatal", &[""])
        || lower.contains("caused by:")
        || has_signal_word(trimmed, lower, "segfault", &["", "ed"])
        || lower.contains("segmentation fault")
        || lower.contains("core dumped")
        || lower.contains("stack overflow")
        || lower.contains("out of memory")
        || has_signal_word(trimmed, lower, "unhandled", &[""])
        || has_signal_word(trimmed, lower, "aborted", &[""])
        || lower.contains("abort trap")
        || lower.contains("undefined reference")
        || lower.contains("unresolved external")
        || lower.contains("cannot find")
        || lower.contains("no such file")
        || lower.contains("permission denied")
        || lower.contains("command not found")
        || lower == "fail"
        || lower.starts_with("fail ")
        || lower.starts_with("fail:")
        || lower.starts_with("fail\t")
        || trimmed.starts_with("--- FAIL:")
        || trimmed.starts_with("--- FAIL ")
        || trimmed.starts_with("● ")
        || trimmed.starts_with("× ")
        || trimmed.starts_with("✕ ")
        || lower.starts_with("err:")
        || lower.starts_with("err ")
        || lower.starts_with("[err]")
        || trimmed.starts_with("E   ")
        || has_exit_err
        || contains_cjk_error_outside_zero(trimmed, "错误")
        || trimmed.contains("异常")
        || contains_cjk_error_outside_zero(trimmed, "失败")
        || trimmed.contains("致命")
        || trimmed.contains("报错")
        || trimmed.contains("崩溃")
        || contains_cjk_error_outside_zero(trimmed, "エラー")
        || contains_cjk_error_outside_zero(trimmed, "失敗")
        || trimmed.contains("例外")
        || trimmed.contains("致命的");
    if is_hard {
        return SignalLevel::Error;
    }

    if lower.contains("warning:")
        || lower.contains("[warn]")
        || lower.contains("warn:")
        || trimmed.contains("警告:")
        || trimmed.contains("警告：")
    {
        return SignalLevel::Warning;
    }

    SignalLevel::None
}

pub(crate) fn classify_signal_line(trimmed: &str) -> SignalLevel {
    if trimmed.is_empty() {
        return SignalLevel::None;
    }
    let lower = trimmed.to_ascii_lowercase();
    classify_signal_line_lower(trimmed, &lower)
}

pub(crate) fn is_hard_error_line(trimmed: &str) -> bool {
    classify_signal_line(trimmed) == SignalLevel::Error
}

fn is_structured_error_line_lower(trimmed: &str, lower: &str) -> bool {
    lower.starts_with("error:")
        || lower.starts_with("error[")
        || lower.starts_with("fatal:")
        || lower.starts_with("fatal error")
        || lower.starts_with("traceback (most recent call last)")
        || lower.starts_with("thread '")
        || lower.starts_with("failed ")
        || lower.starts_with("failed:")
        || lower == "fail"
        || lower.starts_with("fail ")
        || lower.starts_with("fail:")
        || lower.starts_with("fail\t")
        || trimmed.starts_with("--- FAIL:")
        || trimmed.starts_with("--- FAIL ")
        || trimmed.starts_with("● ")
        || trimmed.starts_with("× ")
        || trimmed.starts_with("✕ ")
        || lower.starts_with("panic:")
        || lower.starts_with("panicked at")
        || lower.starts_with("caused by:")
        || lower.starts_with("[error]")
        || lower.starts_with("[err]")
        || lower.starts_with("[fatal]")
        || lower.starts_with("err:")
        || lower.starts_with("exception:")
        || lower.starts_with("unhandled")
        || trimmed.starts_with("E   ")
        || trimmed.starts_with("错误:")
        || trimmed.starts_with("错误：")
        || trimmed.starts_with("异常:")
        || trimmed.starts_with("异常：")
        || trimmed.starts_with("致命")
        || trimmed.starts_with("报错")
        || trimmed.starts_with("エラー:")
        || trimmed.starts_with("失敗:")
        || trimmed.starts_with("例外:")
        || lower.contains(" [error]")
        || lower.contains(" [fatal]")
        || lower.contains(" error ")
        || lower.contains(": error:")
        || lower.contains(": error ")
        || lower.contains(": fatal error")
        || lower.contains("]: error")
}

#[allow(dead_code)]
pub(crate) fn is_structured_error_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    classify_signal_line_lower(trimmed, &lower) == SignalLevel::Error
        && is_structured_error_line_lower(trimmed, &lower)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LineSignal {
    pub level: SignalLevel,
    pub is_chatter_or_pass: bool,
    pub is_structured_error: bool,
}

pub(crate) fn analyze_signal_line_with_buf(trimmed: &str, lower_buf: &mut String) -> LineSignal {
    if trimmed.is_empty() {
        return LineSignal {
            level: SignalLevel::None,
            is_chatter_or_pass: false,
            is_structured_error: false,
        };
    }
    lower_buf.clear();
    lower_buf.push_str(trimmed);
    lower_buf.make_ascii_lowercase();
    let lower = lower_buf.as_str();
    if is_build_chatter_shape(trimmed, lower) || is_passing_test_shape(trimmed, lower) {
        return LineSignal {
            level: SignalLevel::None,
            is_chatter_or_pass: true,
            is_structured_error: false,
        };
    }
    let level = classify_signal_line_lower(trimmed, lower);
    let is_structured_error =
        level == SignalLevel::Error && is_structured_error_line_lower(trimmed, lower);
    LineSignal {
        level,
        is_chatter_or_pass: false,
        is_structured_error,
    }
}

pub(crate) fn is_build_chatter(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    is_build_chatter_shape(trimmed, &lower)
}

pub(crate) fn is_passing_test_line(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    is_passing_test_shape(trimmed, &lower)
}

fn is_build_chatter_buf(trimmed: &str, lower_buf: &mut String) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    lower_buf.clear();
    lower_buf.push_str(trimmed);
    lower_buf.make_ascii_lowercase();
    is_build_chatter_shape(trimmed, lower_buf.as_str())
}

fn is_passing_test_line_buf(trimmed: &str, lower_buf: &mut String) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    lower_buf.clear();
    lower_buf.push_str(trimmed);
    lower_buf.make_ascii_lowercase();
    is_passing_test_shape(trimmed, lower_buf.as_str())
}

/// Deterministic CLI noise compressor: folds verbose build/test chatter and exact duplicates
/// while preserving 100% of failure/error/panic diagnostics.
pub fn fold_compact(input: &str) -> String {
    let raw_lines: Vec<&str> = input.lines().collect();
    if raw_lines.is_empty() {
        return String::new();
    }

    let mut out: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut lower_buf = String::with_capacity(128);
    let mut i = 0;
    while i < raw_lines.len() {
        let trimmed = raw_lines[i].trim();

        if is_build_chatter_buf(trimmed, &mut lower_buf) {
            let start = i;
            while i < raw_lines.len() && is_build_chatter_buf(raw_lines[i].trim(), &mut lower_buf) {
                i += 1;
            }
            let count = i - start;
            if count > 4 {
                out.push(format!("[folded {count} build/compile progress lines]"));
            } else {
                for l in &raw_lines[start..i] {
                    out.push((*l).to_string());
                }
            }
            continue;
        }

        if is_passing_test_line_buf(trimmed, &mut lower_buf) {
            let start = i;
            while i < raw_lines.len()
                && is_passing_test_line_buf(raw_lines[i].trim(), &mut lower_buf)
            {
                i += 1;
            }
            let count = i - start;
            if count > 5 {
                out.push(format!("[folded {count} passing test lines]"));
            } else {
                for l in &raw_lines[start..i] {
                    out.push((*l).to_string());
                }
            }
            continue;
        }

        let line = raw_lines[i];
        let mut rep = 1usize;
        while i + rep < raw_lines.len() && raw_lines[i + rep] == line {
            rep += 1;
        }
        out.push(line.to_string());
        if rep > 2 {
            out.push(format!("... [repeated {} more times]", rep - 1));
        } else if rep == 2 {
            out.push(line.to_string());
        }
        i += rep;
    }

    let mut joined = out.join("\n");
    if input.ends_with('\n') && !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CutMode {
    Head,
    HeadTail,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct BudgetFrame<'a> {
    pub header: &'a str,
    pub body: &'a str,
    pub footer: &'a str,
}

impl<'a> BudgetFrame<'a> {
    #[allow(dead_code)]
    pub(crate) fn body_budget(&self, max_bytes: usize) -> usize {
        if max_bytes == 0 {
            return 0;
        }
        max_bytes.saturating_sub(self.header.len() + self.footer.len())
    }

    pub(crate) fn render(&self, max_bytes: usize, mode: CutMode) -> String {
        self.render_with_note(max_bytes, mode, "")
    }

    pub(crate) fn render_with_note(&self, max_bytes: usize, mode: CutMode, note: &str) -> String {
        if max_bytes == 0 {
            return String::new();
        }
        let fixed = self.header.len() + self.footer.len();
        if fixed >= max_bytes {
            if self.header.is_empty() && self.footer.len() <= max_bytes {
                return fit_utf8_fence_safe(self.footer, max_bytes, CutMode::Head);
            }
            let combined = format!("{}{}", self.header, self.footer);
            return fit_utf8_fence_safe(&combined, max_bytes, CutMode::Head);
        }
        let body_budget = max_bytes - fixed;
        let fitted_body = if self.body.is_empty() {
            String::new()
        } else {
            match mode {
                CutMode::Head => fit_utf8_fence_safe(self.body, body_budget, CutMode::Head),
                CutMode::HeadTail => fit_head_tail_with_note(self.body, body_budget, note),
            }
        };
        let mut out =
            String::with_capacity(self.header.len() + fitted_body.len() + self.footer.len());
        out.push_str(self.header);
        out.push_str(&fitted_body);
        out.push_str(self.footer);
        if out.len() > max_bytes
            || ((out.contains("```") || out.contains("~~~"))
                && scan_unclosed_fence(&out).is_some())
        {
            let safe_body = fit_utf8_fence_safe(&fitted_body, body_budget, CutMode::Head);
            let mut rebuilt =
                String::with_capacity(self.header.len() + safe_body.len() + self.footer.len());
            rebuilt.push_str(self.header);
            rebuilt.push_str(&safe_body);
            rebuilt.push_str(self.footer);
            if rebuilt.len() <= max_bytes
                && (!(rebuilt.contains("```") || rebuilt.contains("~~~"))
                    || scan_unclosed_fence(&rebuilt).is_none())
            {
                rebuilt
            } else {
                fit_utf8_fence_safe(&rebuilt, max_bytes, CutMode::Head)
            }
        } else {
            out
        }
    }
}

fn scan_unclosed_fence(s: &str) -> Option<(usize, String)> {
    if !s.contains("```") && !s.contains("~~~") {
        return None;
    }
    let mut ft = digest::FenceTracker::default();
    let mut open_byte_start: Option<usize> = None;
    let mut offset = 0usize;
    for seg in s.split_inclusive('\n') {
        let line = seg.trim_end_matches(['\n', '\r']);
        let was_active = ft.closing_fence().is_some();
        ft.feed_line(line);
        let is_active = ft.closing_fence().is_some();
        if !was_active && is_active {
            open_byte_start = Some(offset);
        } else if was_active && !is_active {
            open_byte_start = None;
        }
        offset += seg.len();
    }
    ft.closing_fence()
        .map(|close| (open_byte_start.unwrap_or(0), close))
}

pub(crate) fn fit_utf8_fence_safe(text: &str, max_bytes: usize, mode: CutMode) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    match mode {
        CutMode::Head => fit_head_utf8_fence_safe(text, max_bytes),
        CutMode::HeadTail => fit_head_tail_with_note(text, max_bytes, ""),
    }
}

fn fit_head_utf8_fence_safe(text: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let mut limit = max_bytes.min(text.len());
    if text.len() <= max_bytes {
        match scan_unclosed_fence(text) {
            None => return text.to_string(),
            Some((open_start, close)) => {
                let trimmed = text.trim_end_matches(['\r', '\n']);
                let need = close.len() + 1;
                if trimmed.len() + need <= max_bytes {
                    return format!("{trimmed}\n{close}");
                }
                if max_bytes > need {
                    limit = (max_bytes - need).min(text.len());
                } else {
                    return text[..open_start].trim_end_matches(['\r', '\n']).to_string();
                }
            }
        }
    }

    for _ in 0..4 {
        let cut = floor_char_boundary(text, limit);
        let snapped = if cut < text.len() {
            if let Some(nl) = text[..cut].rfind('\n') {
                if nl > 0 && nl >= cut / 3 {
                    nl
                } else {
                    cut
                }
            } else {
                cut
            }
        } else {
            cut
        };
        let prefix = text[..snapped].trim_end_matches('\r');
        match scan_unclosed_fence(prefix) {
            None => {
                if prefix.len() <= max_bytes {
                    return prefix.to_string();
                }
                limit = floor_char_boundary(prefix, max_bytes);
            }
            Some((open_start, close)) => {
                let trimmed = prefix.trim_end_matches('\n');
                let need = close.len() + 1;
                if trimmed.len() + need <= max_bytes {
                    return format!("{trimmed}\n{close}");
                }
                if max_bytes > need {
                    let next_limit = max_bytes - need;
                    if next_limit < limit {
                        limit = next_limit;
                        continue;
                    }
                }
                return prefix[..open_start]
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
            }
        }
    }

    let fallback = text[..floor_char_boundary(text, max_bytes)].trim_end_matches('\r');
    if let Some((open_start, _)) = scan_unclosed_fence(fallback) {
        return fallback[..open_start]
            .trim_end_matches(['\r', '\n'])
            .to_string();
    }
    fallback.to_string()
}

pub fn truncate_cmd_header(cmd: &str, max_chars: usize) -> String {
    let single_line: String = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = single_line.chars().count();
    if count <= max_chars || max_chars < 4 {
        return single_line;
    }
    let cut_byte = single_line
        .char_indices()
        .nth(max_chars - 1)
        .map(|(i, _)| i)
        .unwrap_or(single_line.len());
    BudgetFrame {
        header: "",
        body: &single_line[..cut_byte],
        footer: "…",
    }
    .render(cut_byte + "…".len(), CutMode::Head)
}

pub(crate) fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub(crate) fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn balance_head_tail_fences(text: &str, head_end: usize, tail_start: usize) -> (String, String) {
    let head_raw = text[..head_end].trim_end_matches('\n');
    let mut head_ft = digest::FenceTracker::default();
    for line in head_raw.lines() {
        head_ft.feed_line(line);
    }
    let head = if let Some(close) = head_ft.closing_fence() {
        format!("{head_raw}\n{close}")
    } else {
        head_raw.to_string()
    };

    let tail_raw = text[tail_start..].trim_start_matches('\n');
    if tail_raw.is_empty() {
        return (head, String::new());
    }
    let mut pre_tail_ft = digest::FenceTracker::default();
    for line in text[..tail_start].lines() {
        pre_tail_ft.feed_line(line);
    }
    let mut tail = if let Some(open) = pre_tail_ft.closing_fence() {
        format!("{open}\n{tail_raw}")
    } else {
        tail_raw.to_string()
    };
    let mut tail_ft = digest::FenceTracker::default();
    for line in tail.lines() {
        tail_ft.feed_line(line);
    }
    if let Some(close) = tail_ft.closing_fence() {
        let trimmed_end = tail.trim_end_matches(['\r', '\n']);
        tail = format!("{trimmed_end}\n{close}");
    }
    (head, tail)
}

fn fit_head_tail_with_note(text: &str, max_bytes: usize, note: &str) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if text.len() <= max_bytes {
        return fit_head_utf8_fence_safe(text, max_bytes);
    }

    let total = text.len();
    let make_marker = |omitted: usize| -> String {
        if note.is_empty() {
            format!("\n\n... [output capped: {total} bytes total, {omitted} bytes omitted] ...\n\n")
        } else {
            format!(
                "\n\n... [output capped: {total} bytes total, {omitted} bytes omitted; {note}] ...\n\n"
            )
        }
    };
    let probe_marker = make_marker(total);
    if max_bytes > probe_marker.len() + 32 {
        let mut reserve = 0usize;
        for _ in 0..3 {
            let body_budget = max_bytes.saturating_sub(probe_marker.len() + reserve);
            if body_budget < 24 {
                break;
            }
            let head_target = body_budget / 2;
            let tail_target = body_budget - head_target;

            let mut head_end = floor_char_boundary(text, head_target);
            if let Some(nl) = text[..head_end].rfind('\n') {
                if nl > head_end / 3 {
                    head_end = nl + 1;
                }
            }

            let raw_tail_start = total.saturating_sub(tail_target);
            let mut tail_start = ceil_char_boundary(text, raw_tail_start.max(head_end));
            if let Some(nl) = text[tail_start..].find('\n') {
                if tail_start + nl + 1 < total {
                    tail_start += nl + 1;
                }
            }

            let (head, tail) = balance_head_tail_fences(text, head_end, tail_start);
            let omitted = total.saturating_sub(head_end + total.saturating_sub(tail_start));
            let marker = make_marker(omitted);
            let candidate = if tail.is_empty() {
                format!("{head}{}", marker.trim_end_matches('\n'))
            } else {
                format!("{head}{marker}{tail}")
            };
            if candidate.len() <= max_bytes {
                return candidate;
            }
            reserve += candidate.len() - max_bytes + 4;
        }
    }

    let compact_marker = if note.is_empty() {
        format!("\n... [capped: {total}B] ...")
    } else {
        format!("\n... [capped: {total}B; {note}] ...")
    };
    if max_bytes > compact_marker.len() + 8 {
        let candidate = BudgetFrame {
            header: "",
            body: text,
            footer: &compact_marker,
        }
        .render(max_bytes, CutMode::Head);
        if candidate.len() <= max_bytes {
            return candidate;
        }
    }

    if !note.is_empty() {
        let short = format!("[capped: {total}B; {note}]");
        if short.len() <= max_bytes {
            return short;
        }
    }
    let minimal = format!("[capped: {total}B]");
    if minimal.len() <= max_bytes {
        return minimal;
    }
    fit_head_utf8_fence_safe(text, max_bytes)
}

/// Strictly truncates UTF-8 `text` keeping head and tail so the returned string is NEVER longer
/// than `max_bytes` (when `max_bytes > 0`).
pub(crate) fn truncate_head_tail_strict(text: &str, max_bytes: usize, note: &str) -> String {
    if max_bytes == 0 || text.len() <= max_bytes {
        return text.to_string();
    }
    fit_head_tail_with_note(text, max_bytes, note)
}

pub fn cap_mcp_output(text: String, max_bytes: usize) -> String {
    let cleaned = strip_ansi(&text);
    if max_bytes == 0 || cleaned.len() <= max_bytes {
        return cleaned;
    }
    let saved_note = match save_overflow_file(&cleaned) {
        Ok(p) => format!(
            "full output saved to: {} — inspect with rg/head/slice",
            p.display()
        ),
        Err(e) => format!("failed to save full output: {e}"),
    };
    truncate_head_tail_strict(&cleaned, max_bytes, &saved_note)
}

#[derive(Debug, Clone)]
pub(crate) struct StreamBody {
    pub stdout: String,
    pub stderr: String,
}

impl StreamBody {
    pub(crate) fn from_run(out: &RunOutput, compact: bool) -> Self {
        let clean_stream = |raw: &str| -> String {
            if raw.is_empty() {
                return String::new();
            }
            let cleaned = strip_ansi(raw);
            if compact {
                fold_compact(&cleaned)
            } else {
                cleaned
            }
        };
        Self {
            stdout: clean_stream(&out.stdout),
            stderr: clean_stream(&out.stderr),
        }
    }

    pub(crate) fn from_error(err: &str) -> Self {
        Self {
            stdout: format!("{err}\n"),
            stderr: String::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.stdout.is_empty() && self.stderr.is_empty()
    }

    pub(crate) fn has_both_streams(&self) -> bool {
        !self.stdout.is_empty() && !self.stderr.is_empty()
    }

    pub(crate) fn ends_with_newline(&self) -> bool {
        !self.is_empty()
    }

    pub(crate) fn combined_len(&self) -> usize {
        let mut len = 0usize;
        if !self.stdout.is_empty() {
            len += self.stdout.len();
            if !self.stdout.ends_with('\n') {
                len += 1;
            }
        }
        if !self.stderr.is_empty() {
            if !self.stdout.is_empty() {
                len += "[stderr]\n".len();
            }
            len += self.stderr.len();
            if !self.stderr.ends_with('\n') {
                len += 1;
            }
        }
        len
    }

    pub(crate) fn push_combined_into(&self, out: &mut String) -> usize {
        let mut lines = 0usize;
        if !self.stdout.is_empty() {
            out.push_str(&self.stdout);
            lines += self.stdout.bytes().filter(|&b| b == b'\n').count();
            if !self.stdout.ends_with('\n') {
                out.push('\n');
                lines += 1;
            }
        }
        if !self.stderr.is_empty() {
            if !self.stdout.is_empty() {
                out.push_str("[stderr]\n");
                lines += 1;
            }
            out.push_str(&self.stderr);
            lines += self.stderr.bytes().filter(|&b| b == b'\n').count();
            if !self.stderr.ends_with('\n') {
                out.push('\n');
                lines += 1;
            }
        }
        lines
    }

    pub(crate) fn render_combined(&self) -> String {
        let mut out = String::with_capacity(self.combined_len());
        self.push_combined_into(&mut out);
        out
    }
}

pub(crate) fn render_source_ref(src: &SourceRef, body: &str, budget: usize) -> String {
    let hint = JumpHint::Web {
        url: src.url.clone(),
        compact_only: budget < 1_500,
    };
    let is_raw = src.kind == "raw";
    let kind_hint = Some(src.kind.as_str());
    let rendered = if let Some(ref q) = src.query {
        if !src.filtered {
            if let Some(full) = web::read_cached_display_body(
                &src.url,
                is_raw,
                src.keep_links,
                src.cache_path.as_deref(),
            ) {
                digest::extract_query_chunks(&full, q, budget, kind_hint, 0, &hint)
            } else {
                digest::extract_query_chunks(body, q, budget, kind_hint, 0, &hint)
            }
        } else {
            digest::extract_query_chunks(body, q, budget, kind_hint, 0, &hint)
        }
    } else {
        digest::smart_digest(body, budget, kind_hint, 0, &hint)
    };
    if budget > 0 && rendered.len() > budget {
        fit_utf8_fence_safe(&rendered, budget, CutMode::HeadTail)
    } else {
        rendered
    }
}

pub struct FormattedOutput {
    pub text: String,
    pub raw_bytes: usize,
    pub sent_bytes: usize,
    pub spilled: bool,
}

#[cfg(test)]
pub fn format_capped_run(out: &RunOutput, max_bytes: usize, compact: bool) -> String {
    format_capped_run_measured(out, max_bytes, compact).text
}

pub fn format_capped_run_measured(
    out: &RunOutput,
    max_bytes: usize,
    compact: bool,
) -> FormattedOutput {
    let streams = StreamBody::from_run(out, compact);
    let timing_footer = out.timing_footer();
    let body_len = streams.combined_len();
    let sep_len = usize::from(body_len > 0 && !streams.ends_with_newline());
    let raw_bytes = body_len + sep_len + timing_footer.len();

    if max_bytes == 0 || raw_bytes <= max_bytes {
        let mut text = streams.render_combined();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&timing_footer);
        let sent_bytes = text.len();
        return FormattedOutput {
            text,
            raw_bytes,
            sent_bytes,
            spilled: false,
        };
    }

    let is_web_source = out.source_ref.is_some();
    let reserved_footer = if streams.is_empty() {
        timing_footer.clone()
    } else {
        format!("\n{timing_footer}")
    };
    let body_budget = max_bytes.saturating_sub(reserved_footer.len());

    let digested_body = if body_budget >= 32 {
        digest_for_run(out, &streams, body_budget)
    } else {
        String::new()
    };

    let text = if !digested_body.is_empty() {
        let body_trimmed = digested_body.trim_end_matches('\n');
        let frame_footer = if body_trimmed.is_empty() {
            timing_footer.as_str()
        } else {
            reserved_footer.as_str()
        };
        BudgetFrame {
            header: "",
            body: body_trimmed,
            footer: frame_footer,
        }
        .render(max_bytes, CutMode::HeadTail)
    } else {
        let full_body = streams.render_combined();
        let body_trimmed = full_body.trim_end_matches('\n');
        let frame_footer = if body_trimmed.is_empty() {
            timing_footer.as_str()
        } else {
            reserved_footer.as_str()
        };
        BudgetFrame {
            header: "",
            body: body_trimmed,
            footer: frame_footer,
        }
        .render(max_bytes, CutMode::HeadTail)
    };

    let sent_bytes = text.len();
    FormattedOutput {
        text,
        raw_bytes,
        sent_bytes,
        spilled: !is_web_source,
    }
}

fn digest_local_output(
    streams: &StreamBody,
    exit_failed: bool,
    budget: usize,
    line_offset: usize,
    hint: &JumpHint,
) -> String {
    if budget == 0 {
        return String::new();
    }
    let kind_hint = if exit_failed { Some("log") } else { None };
    let mut rendered = if streams.has_both_streams() && budget >= 240 {
        let stdout_part = streams.stdout.as_str();
        let stderr_part = streams.stderr.as_str();
        let marker = "\n[stderr]\n";
        let stdout_newlines = stdout_part.bytes().filter(|&b| b == b'\n').count()
            + usize::from(!stdout_part.ends_with('\n'));
        let stderr_line_offset = line_offset + stdout_newlines + 1;
        let stderr_budget = (budget / 2)
            .min(stderr_part.len() + 24)
            .max(120)
            .min(budget.saturating_sub(80));
        let min_stdout_budget = budget.saturating_sub(stderr_budget + marker.len() + 2);
        let stdout_will_omit_or_digest =
            min_stdout_budget < 64 || stdout_part.len() > min_stdout_budget;
        let stderr_hint = if stderr_part.len() > stderr_budget && !stdout_will_omit_or_digest {
            hint
        } else {
            &JumpHint::None
        };
        let stderr_rendered = if stderr_part.len() <= stderr_budget {
            stderr_part.trim_end_matches('\n').to_string()
        } else {
            digest::smart_digest(
                stderr_part,
                stderr_budget,
                Some("log"),
                stderr_line_offset,
                stderr_hint,
            )
        };
        let stdout_budget = budget.saturating_sub(stderr_rendered.len() + marker.len() + 2);
        if stdout_budget >= 64 {
            let stdout_hint = if matches!(stderr_hint, JumpHint::None) {
                hint
            } else {
                &JumpHint::None
            };
            let stdout_rendered = digest::smart_digest(
                stdout_part,
                stdout_budget,
                kind_hint,
                line_offset,
                stdout_hint,
            );
            format!(
                "{}{}{}",
                stdout_rendered.trim_end_matches('\n'),
                marker,
                stderr_rendered
            )
        } else {
            let stderr_only = if stderr_part.len() > budget.saturating_sub(10) {
                digest::smart_digest(
                    stderr_part,
                    budget.saturating_sub(10),
                    Some("log"),
                    stderr_line_offset,
                    hint,
                )
            } else {
                stderr_rendered
            };
            format!("[stderr]\n{stderr_only}")
        }
    } else {
        let combined = streams.render_combined();
        let is_slice_output = streams.stderr.is_empty()
            && combined
                .lines()
                .next()
                .is_some_and(|line| line.starts_with("==> ") && line.ends_with(" <=="));
        if is_slice_output && combined.len() <= budget.saturating_mul(2) {
            combined
        } else {
            digest::smart_digest(&combined, budget, kind_hint, line_offset, hint)
        }
    };

    if let JumpHint::SpillFile {
        path,
        is_batch: false,
    } = hint
    {
        if !rendered.contains(path.as_str()) {
            let spill_line = format!("\n[full output saved to: {path}]");
            if rendered.len() + spill_line.len() <= budget {
                rendered.push_str(&spill_line);
            } else if budget > spill_line.len() + 24 {
                rendered = BudgetFrame {
                    header: "",
                    body: rendered.trim_end_matches('\n'),
                    footer: &spill_line,
                }
                .render(budget, CutMode::HeadTail);
            }
        }
    }

    if rendered.len() > budget {
        fit_utf8_fence_safe(&rendered, budget, CutMode::HeadTail)
    } else {
        rendered
    }
}

fn digest_for_run(out: &RunOutput, streams: &StreamBody, body_budget: usize) -> String {
    if body_budget == 0 {
        return String::new();
    }
    let rendered = if let Some(ref src) = out.source_ref {
        let body = streams.render_combined();
        render_source_ref(src, &body, body_budget)
    } else {
        let full = streams.render_combined();
        let hint = match save_overflow_file(&full) {
            Ok(p) => JumpHint::SpillFile {
                path: p.display().to_string(),
                is_batch: false,
            },
            Err(_) => JumpHint::None,
        };
        let exit_failed = out.exit_code != 0 || out.timed_out;
        digest_local_output(streams, exit_failed, body_budget, 0, &hint)
    };
    if rendered.len() > body_budget {
        fit_utf8_fence_safe(&rendered, body_budget, CutMode::HeadTail)
    } else {
        rendered
    }
}

/// Formats `run_batch` output while enforcing an optional total byte budget across all jobs
/// with proportional per-job fairness (short jobs stay 100% verbatim).
#[cfg(test)]
pub fn format_budgeted_batch(
    batch: &BatchOutput,
    jobs: &[BatchJob],
    total_budget: usize,
    compact: bool,
) -> String {
    format_budgeted_batch_measured(batch, jobs, total_budget, compact).text
}

pub fn format_budgeted_batch_measured(
    batch: &BatchOutput,
    jobs: &[BatchJob],
    total_budget: usize,
    compact: bool,
) -> FormattedOutput {
    let mut headers = Vec::with_capacity(jobs.len());
    let mut streams_list: Vec<StreamBody> = Vec::with_capacity(jobs.len());
    let mut footers = Vec::with_capacity(jobs.len());
    let mut src_refs: Vec<Option<&SourceRef>> = Vec::with_capacity(jobs.len());
    let mut exit_failed_flags: Vec<bool> = Vec::with_capacity(jobs.len());

    let mut builtin_count = 0usize;
    let mut external_count = 0usize;
    let mut error_count = 0usize;
    let mut skipped_count = 0usize;

    let build_headers = |limit: usize| -> Vec<String> {
        jobs.iter()
            .enumerate()
            .map(|(i, job)| {
                let short_cmd = truncate_cmd_header(&job.cmd, limit);
                match &job.id {
                    Some(id) => format!("=== [{} · {id}] {short_cmd} ===\n", i + 1),
                    None => format!("=== [{}] {short_cmd} ===\n", i + 1),
                }
            })
            .collect()
    };
    headers.extend(build_headers(MAX_CMD_HEADER_CHARS));

    for res in &batch.results {
        match res {
            Ok(run) => {
                if run.used_external {
                    external_count += 1;
                } else {
                    builtin_count += 1;
                }
                let failed = run.exit_code != 0 || run.timed_out;
                if failed {
                    error_count += 1;
                }
                exit_failed_flags.push(failed);
                streams_list.push(StreamBody::from_run(run, compact));
                footers.push(run.timing_footer());
                src_refs.push(run.source_ref.as_ref());
            }
            Err(err) => {
                error_count += 1;
                if err.starts_with("skipped:") {
                    skipped_count += 1;
                }
                exit_failed_flags.push(true);
                streams_list.push(StreamBody::from_error(err));
                footers.push("[0ms · error]".to_string());
                src_refs.push(None);
            }
        }
    }

    let total = batch.results.len();
    let mut footer_parts = vec![
        format!("{}ms", batch.total_elapsed_ms),
        format!("{total} jobs"),
    ];
    if external_count == 0 {
        footer_parts.push(format!("{builtin_count} built-in"));
    } else if builtin_count == 0 {
        footer_parts.push(format!("{external_count} external"));
    } else {
        footer_parts.push(format!("{builtin_count} built-in, {external_count} external"));
    }
    if error_count > 0 {
        footer_parts.push(format!("{error_count} failed"));
    }
    if skipped_count > 0 {
        footer_parts.push(format!("{skipped_count} skipped"));
    }
    let batch_footer = format!("\n\n[{}]", footer_parts.join(" · "));

    let body_lens: Vec<usize> = streams_list.iter().map(|s| s.combined_len()).collect();
    let raw_len: usize = headers.iter().map(|h| h.len()).sum::<usize>()
        + body_lens.iter().sum::<usize>()
        + footers.iter().map(|f| f.len() + 1).sum::<usize>()
        + jobs.len().saturating_sub(1) * 2
        + batch_footer.len();

    let assemble_with = |hdrs: &[String], cur_bodies: &[String], extra_note: Option<&str>| -> String {
        let mut out = String::new();
        for i in 0..jobs.len() {
            if i > 0 {
                out.push_str("\n\n");
            }
            out.push_str(&hdrs[i]);
            let b = &cur_bodies[i];
            if !b.is_empty() {
                out.push_str(b);
                if !b.ends_with('\n') {
                    out.push('\n');
                }
            }
            out.push_str(&footers[i]);
        }
        out.push_str(&batch_footer);
        if let Some(note) = extra_note {
            out.push('\n');
            out.push_str(note);
        }
        out
    };

    if total_budget == 0 || raw_len <= total_budget {
        let bodies: Vec<String> = streams_list.iter().map(|s| s.render_combined()).collect();
        let text = assemble_with(&headers, &bodies, None);
        let len = text.len();
        return FormattedOutput {
            text,
            raw_bytes: len,
            sent_bytes: len,
            spilled: false,
        };
    }

    // Build complete raw output once AND record exact 0-based line offset for each job body
    let mut raw_full = String::with_capacity(raw_len);
    let mut job_line_offsets = Vec::with_capacity(jobs.len());
    let mut cur_lines = 0usize;
    for i in 0..jobs.len() {
        if i > 0 {
            raw_full.push_str("\n\n");
            cur_lines += 2;
        }
        raw_full.push_str(&headers[i]);
        cur_lines += headers[i].bytes().filter(|&c| c == b'\n').count();
        job_line_offsets.push(cur_lines);
        cur_lines += streams_list[i].push_combined_into(&mut raw_full);
        raw_full.push_str(&footers[i]);
        cur_lines += footers[i].bytes().filter(|&c| c == b'\n').count();
    }
    raw_full.push_str(&batch_footer);

    let raw_full_bytes = raw_full.len();
    let spill_path = save_overflow_file(&raw_full);
    let (spill_path_str, spill_note) = match &spill_path {
        Ok(p) => {
            let s = p.display().to_string();
            (Some(s.clone()), format!("full batch saved to: {s}"))
        }
        Err(e) => (None, format!("failed to save batch: {e}")),
    };
    let footer_hint =
        format!("[batch output capped at {total_budget}B from {raw_len}B — {spill_note}]");

    let calc_fixed_overhead = |hdrs: &[String]| -> usize {
        hdrs.iter().map(|h| h.len()).sum::<usize>()
            + footers.iter().map(|f| f.len() + 1).sum::<usize>()
            + jobs.len().saturating_sub(1) * 2
            + batch_footer.len()
            + footer_hint.len()
            + 8
    };

    let mut fixed_overhead = calc_fixed_overhead(&headers);
    if fixed_overhead.saturating_mul(2) > total_budget && jobs.len() >= 8 {
        headers = build_headers(COMPACT_CMD_HEADER_CHARS);
        fixed_overhead = calc_fixed_overhead(&headers);
    }

    let body_budget = total_budget.saturating_sub(fixed_overhead);

    // Two-pass water-filling allocation so short outputs never lose bytes to one huge job
    let mut alloc = vec![None::<usize>; jobs.len()];
    let mut rem_budget = body_budget;
    let mut remaining = jobs.len();

    loop {
        if remaining == 0 {
            break;
        }
        let fair_share = rem_budget / remaining;
        let mut changed = false;
        for i in 0..jobs.len() {
            if alloc[i].is_none() && body_lens[i] <= fair_share {
                alloc[i] = Some(body_lens[i]);
                rem_budget = rem_budget.saturating_sub(body_lens[i]);
                remaining -= 1;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let capped_bodies: Vec<String> = match rem_budget.checked_div(remaining) {
        None => streams_list.iter().map(|s| s.render_combined()).collect(),
        Some(share) => streams_list
            .iter()
            .enumerate()
            .map(|(i, s)| {
                if alloc[i].is_some() || body_lens[i] <= share {
                    s.render_combined()
                } else if share == 0 {
                    String::new()
                } else if let Some(src) = src_refs[i] {
                    let body = s.render_combined();
                    render_source_ref(src, &body, share)
                } else {
                    let hint = match &spill_path_str {
                        Some(p) => JumpHint::SpillFile {
                            path: p.clone(),
                            is_batch: true,
                        },
                        None => JumpHint::None,
                    };
                    digest_local_output(
                        s,
                        exit_failed_flags[i],
                        share,
                        job_line_offsets[i],
                        &hint,
                    )
                }
            })
            .collect(),
    };

    let assembled = assemble_with(&headers, &capped_bodies, Some(&footer_hint));
    if assembled.len() <= total_budget {
        let sent_bytes = assembled.len();
        return FormattedOutput {
            text: assembled,
            raw_bytes: raw_full_bytes,
            sent_bytes,
            spilled: true,
        };
    }

    // Tight budget fallback: preserve short jobs (alloc[i].is_some()) and only shrink oversized bodies
    let compacted_bodies: Vec<String> = capped_bodies
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if alloc[i].is_some() && b.len() <= 256 {
                b.clone()
            } else if b.len() > 128 {
                truncate_head_tail_strict(b, 128, "")
            } else {
                b.clone()
            }
        })
        .collect();
    let retry = assemble_with(&headers, &compacted_bodies, Some(&footer_hint));
    if retry.len() <= total_budget {
        let sent_bytes = retry.len();
        return FormattedOutput {
            text: retry,
            raw_bytes: raw_full_bytes,
            sent_bytes,
            spilled: true,
        };
    }
    let text = truncate_head_tail_strict(&assembled, total_budget, &spill_note);
    let sent_bytes = text.len();
    FormattedOutput {
        text,
        raw_bytes: raw_full_bytes,
        sent_bytes,
        spilled: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_run(stdout: &str) -> RunOutput {
        RunOutput {
            stdout: stdout.to_string(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code: 0,
            elapsed_ms: 5,
            elapsed_us: 5000,
            used_builtin: true,
            used_external: false,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: None,
            hint: None,
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        }
    }

    #[test]
    fn near_budget_slice_output_keeps_its_code_lines() {
        let mut text = String::from("==> src/file.rs:1-10 (of 100) <==\n");
        for line in 1..=10 {
            text.push_str(&format!(
                "{line}: pub fn f{line}() {{ let marker = \"{}\"; }}\n",
                "x".repeat(80)
            ));
        }
        let streams = StreamBody {
            stdout: text.clone(),
            stderr: String::new(),
        };
        let budget = text.len() * 3 / 4;
        let rendered = digest_local_output(&streams, false, budget, 0, &JumpHint::None);

        assert!(rendered.len() <= budget);
        assert!(rendered.contains("==> src/file.rs:1-10 (of 100) <=="));
        assert!(rendered.contains("pub fn f1"));
        assert!(!rendered.contains("[table:"));
    }

    #[test]
    fn strip_ansi_removes_colors_and_osc() {
        let raw = "\x1b[31merror\x1b[0m: plain \x1b]0;title\x07text\n";
        assert_eq!(strip_ansi(raw), "error: plain text\n");
    }

    #[test]
    fn fold_compact_collapses_chatter_but_keeps_errors() {
        let mut lines = Vec::new();
        for i in 0..10 {
            lines.push(format!("   Compiling crate_{i} v0.1.0"));
        }
        lines.push("error[E0308]: mismatched types".to_string());
        for _ in 0..8 {
            lines.push("test mod::ok_test ... ok".to_string());
        }
        let folded = fold_compact(&lines.join("\n"));
        assert!(folded.contains("folded 10 build/compile"));
        assert!(folded.contains("error[E0308]: mismatched types"));
        assert!(folded.contains("folded 8 passing test lines"));
    }

    #[test]
    fn fold_compact_pytest_passes_but_keeps_all_failures() {
        let mut lines = Vec::new();
        for i in 0..400 {
            lines.push(format!("PASSED tests/test_mod{}.py::test_case_{i}", i % 40));
        }
        lines.push("FAILED tests/test_mod0.py::test_case_0 - AssertionError: expected 200, got 500".to_string());
        for i in 400..800 {
            lines.push(format!("tests/test_mod{}.py::test_case_{i} PASSED [ 50%]", i % 40));
        }
        let folded = fold_compact(&lines.join("\n"));
        assert_eq!(
            folded.matches("folded 400 passing test lines").count(),
            2,
            "{folded}"
        );
        assert!(folded.contains("FAILED tests/test_mod0.py::test_case_0"), "{folded}");
        assert!(folded.len() < 800, "pytest log should fold to a few lines, got {}", folded.len());
    }

    #[test]
    fn budgeted_batch_preserves_short_jobs_and_caps_total() {
        let jobs = vec![
            BatchJob { id: None, cmd: "short_one".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![] },
            BatchJob { id: None, cmd: "huge_one".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![] },
            BatchJob { id: None, cmd: "short_two".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![] },
        ];
        let huge = (0..1000).map(|i| format!("HUGE_LINE_{i:04}_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n")).collect::<String>();
        let batch = BatchOutput {
            results: vec![
                Ok(mk_run("EXACT_SHORT_1\n")),
                Ok(mk_run(&huge)),
                Ok(mk_run("EXACT_SHORT_2\n")),
            ],
            total_elapsed_ms: 12,
        };

        let out = format_budgeted_batch(&batch, &jobs, 4096, false);
        assert!(out.len() <= 4096, "got {}", out.len());
        assert!(out.contains("EXACT_SHORT_1"));
        assert!(out.contains("EXACT_SHORT_2"));
        assert!(out.contains("full batch saved to:"));

        // Clean up spill file
        if let Some(start) = out.find("full batch saved to: ") {
            let rest = &out[start + "full batch saved to: ".len()..];
            let end = rest.find(']').unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn strict_caps_never_exceed_budget() {
        let big = "αβγδεζηθικλμνξοπρστυφχψω\n".repeat(400);
        let run = mk_run(&big);
        let cleanup_spill = |s: &str| {
            if let Some(start) = s.find("full output saved to: ") {
                let rest = &s[start + "full output saved to: ".len()..];
                if let Some(end) = rest.find(" — ") {
                    let _ = std::fs::remove_file(rest[..end].trim());
                }
            }
        };
        for cap in [200usize, 512, 1024, 4096] {
            let formatted = format_capped_run(&run, cap, false);
            cleanup_spill(&formatted);
            assert!(formatted.len() <= cap, "run cap {cap} exceeded: {}", formatted.len());
            let capped_only = cap_mcp_output(big.clone(), cap);
            cleanup_spill(&capped_only);
            assert!(capped_only.len() <= cap, "mcp cap {cap} exceeded: {}", capped_only.len());
        }
    }

    #[test]
    fn format_capped_run_with_source_ref_avoids_duplicate_spill_file() {
        let mut big_md = String::from("# Web Guide\n\n");
        for i in 0..80 {
            big_md.push_str(&format!(
                "## Topic {i}\nDetailed explanation of subsystem {i} with concrete examples and APIs.\n\n"
            ));
        }
        assert!(big_md.len() > 5_000);
        let mut run = mk_run(&big_md);
        run.source_ref = Some(SourceRef {
            url: "https://docs.example.test/guide".into(),
            cache_path: None,
            kind: "md".into(),
            query: None,
            keep_links: false,
            filtered: false,
        });
        let formatted = format_capped_run(&run, 2_200, false);
        assert!(formatted.len() <= 2_200, "got {}B", formatted.len());
        assert!(formatted.contains("https://docs.example.test/guide"));
        assert!(!formatted.contains("full output saved to:"));
    }

    #[test]
    fn mixed_17_job_batch_at_8800_keeps_short_verbatim_compacts_urls_and_maps_spill_lines() {
        let mut jobs = Vec::new();
        let mut results = Vec::new();

        // 12 short jobs
        for i in 0..12 {
            let cmd = format!("echo short_{i:02}");
            let body = format!("SHORT_OK_{i:02}\n");
            jobs.push(BatchJob {
                id: Some(format!("s{i:02}")),
                cmd,
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            });
            results.push(Ok(mk_run(&body)));
        }

        // Job 13 (idx 12): huge local build log
        let mut build_log = String::new();
        for i in 0..90 {
            build_log.push_str(&format!("   Compiling crate_{i:02} v0.1.0\n"));
        }
        build_log.push_str("error[E0308]: mismatched types in core/src/lib.rs:42\n");
        jobs.push(BatchJob {
            id: Some("bld".into()),
            cmd: "cargo build".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        results.push(Ok(mk_run(&build_log)));

        // Job 14 (idx 13): huge local Markdown doc
        let mut local_md = String::from("# Local Spec\n\nIntro summary line.\n\n");
        for i in 0..36 {
            local_md.push_str(&format!("## Section {i:02}\nBody paragraph {i} describing config options and benchmarks in detail.\nLine extra A{i}.\nLine extra B{i}.\n\n"));
        }
        jobs.push(BatchJob {
            id: Some("md".into()),
            cmd: "cat spec.md".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        results.push(Ok(mk_run(&local_md)));

        // Job 15 (idx 14): huge local Rust source
        let mut local_rs = String::from("pub mod core_engine {\n");
        for i in 0..140 {
            local_rs.push_str(&format!(
                "    pub fn handler_{i:03}(x: usize) -> usize {{\n        x + {i}\n    }}\n"
            ));
        }
        local_rs.push_str("}\n");
        jobs.push(BatchJob {
            id: Some("rs".into()),
            cmd: "cat src/engine.rs".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        results.push(Ok(mk_run(&local_rs)));

        // Job 16 (idx 15): huge web doc (non-query) with 140+ char URL
        let long_url_a = format!(
            "https://docs.very-long-domain.example.test/api/v2/reference/{}",
            "segment_alpha_".repeat(8)
        );
        assert!(long_url_a.len() > 140);
        let mut web_a = String::from("# Remote API Reference\n\n");
        for i in 0..32 {
            web_a.push_str(&format!("## Endpoint {i}\nReturns JSON payload {i} for orchestration.\n\n"));
        }
        let mut run_web_a = mk_run(&web_a);
        run_web_a.source_ref = Some(SourceRef {
            url: long_url_a.clone(),
            cache_path: None,
            kind: "md".into(),
            query: None,
            keep_links: false,
            filtered: false,
        });
        jobs.push(BatchJob {
            id: Some("wa".into()),
            cmd: format!("fetch {long_url_a}"),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        results.push(Ok(run_web_a));

        // Job 17 (idx 16): huge web doc with query + cached .txt file (rendered once at exact batch share)
        let long_url_b = format!(
            "https://wiki.very-long-domain.example.test/articles/system/{}",
            "watcher_notes_".repeat(8)
        );
        assert!(long_url_b.len() > 140);
        let full_cached_b = "# System Notes\n\nFiller intro.\n\n## File Watcher\nUses ReadDirectoryChangesW overlapped IO and queue_events cleanly.\n\n## Footer\nEnd notes.\n".to_string()
            + &"More unrelated filler text paragraph here.\n\n".repeat(60);
        let tmp_txt = std::env::temp_dir().join(format!("fastsh-batch-query-{}.txt", std::process::id()));
        std::fs::write(&tmp_txt, &full_cached_b).unwrap();
        let mut run_web_b = mk_run(&"x".repeat(4000));
        run_web_b.source_ref = Some(SourceRef {
            url: long_url_b.clone(),
            cache_path: Some(tmp_txt.clone()),
            kind: "md".into(),
            query: Some("ReadDirectoryChangesW watcher".into()),
            keep_links: false,
            filtered: false,
        });
        jobs.push(BatchJob {
            id: Some("wb".into()),
            cmd: format!("fetch {long_url_b} --query watcher"),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        results.push(Ok(run_web_b));

        let batch = BatchOutput {
            results,
            total_elapsed_ms: 42,
        };
        let rendered = format_budgeted_batch(&batch, &jobs, DEFAULT_BATCH_MAX_OUTPUT_BYTES, false);
        assert!(
            rendered.len() <= DEFAULT_BATCH_MAX_OUTPUT_BYTES,
            "exceeded 8800B: got {}B",
            rendered.len()
        );
        for i in 0..12 {
            assert!(
                rendered.contains(&format!("SHORT_OK_{i:02}")),
                "short job {i} was lost!"
            );
        }
        assert!(rendered.contains("error[E0308]"));
        // Web digest cards must stay compact and NOT repeat long URLs inside the body
        assert!(!rendered.contains(&long_url_a));
        assert!(!rendered.contains(&long_url_b));
        assert!(rendered.contains("ReadDirectoryChangesW"));

        // Verify spill file L<s-e> offsets match exact lines in saved batch spill file
        let marker = "full batch saved to: ";
        let s_pos = rendered.find(marker).expect("missing batch spill marker") + marker.len();
        let e_pos = rendered[s_pos..].find(']').unwrap() + s_pos;
        let spill_path = PathBuf::from(rendered[s_pos..e_pos].trim());
        let spill_text = std::fs::read_to_string(&spill_path).unwrap();
        let spill_lines: Vec<&str> = spill_text.lines().collect();

        // Extract job [14 · md] section from rendered output and verify every L<s-e> marker!
        let j14_start = rendered.find("=== [14").unwrap();
        let j15_start = rendered.find("=== [15").unwrap();
        let j14_slice = &rendered[j14_start..j15_start];
        let mut checked = 0usize;
        for line in j14_slice.lines() {
            if let Some(rest) = line.strip_prefix('L') {
                if let Some((range, heading)) = rest.split_once(' ') {
                    if let Some((s_str, _)) = range.split_once('-') {
                        if let Ok(line_no) = s_str.parse::<usize>() {
                            let hd = heading.split(" — ").next().unwrap_or(heading).trim();
                            let hd_clean = hd.split(" [").next().unwrap_or(hd).trim();
                            if hd_clean.starts_with('#') {
                                assert_eq!(
                                    spill_lines[line_no - 1].trim(),
                                    hd_clean,
                                    "spill L{line_no} mismatch for {hd_clean}"
                                );
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(checked >= 1, "expected at least 1 L<s-e> heading check in j14:\n{j14_slice}");

        let _ = std::fs::remove_file(&spill_path);
        let _ = std::fs::remove_file(&tmp_txt);
    }

    #[test]
    fn strip_ansi_preserves_utf8_and_strips_iso2022_and_zero_share_batch_caps() {
        assert_eq!(strip_ansi("\x1b(Bhello\x1bé world\x1b[31m!"), "helloé world!");

        let long = "line\n".repeat(400);
        let jobs: Vec<BatchJob> = (0..10)
            .map(|i| BatchJob {
                id: Some(format!("j{i}")),
                cmd: format!("echo {i}"),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            })
            .collect();
        let batch = BatchOutput {
            results: (0..10).map(|_| Ok(mk_run(&long))).collect(),
            total_elapsed_ms: 10,
        };
        // Very tight budget where remaining share can hit 0: must never emit full untruncated bodies.
        let rendered = format_budgeted_batch(&batch, &jobs, 160, false);
        assert!(rendered.len() <= 160, "rendered len {}", rendered.len());
        if let Some(start) = rendered.find("full batch saved to: ") {
            let rest = &rendered[start + "full batch saved to: ".len()..];
            let end = rest.find(']').unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn stderr_error_survives_huge_stdout_and_passing_error_names_fold() {
        // 1. Huge stdout + failing stderr capped at 2000B preserves stderr FatalError
        let big_stdout = (0..600)
            .map(|i| format!("stdout progress record number {i:04} padding payload text\n"))
            .collect::<String>();
        assert!(big_stdout.len() > 25_000);
        let mut run = mk_run(&big_stdout);
        run.stderr = "FatalError: disk full at writer.rs:99\n".to_string();
        run.exit_code = 1;

        let formatted = format_capped_run(&run, 2000, false);
        assert!(formatted.len() <= 2000, "got {}B", formatted.len());
        assert!(
            formatted.contains("FatalError: disk full at writer.rs:99"),
            "stderr error was dropped:\n{formatted}"
        );
        if let Some(start) = formatted.find("full output saved to: ") {
            let rest = &formatted[start + "full output saved to: ".len()..];
            if let Some(end) = rest.find(" — ") {
                let _ = std::fs::remove_file(rest[..end].trim());
            }
        }

        // 2. Compiling thiserror & passing tests with `_errors` in name fold cleanly
        let mut lines = vec!["   Compiling thiserror v2.0.0".to_string()];
        for i in 0..9 {
            lines.push(format!("   Compiling crate_{i} v0.1.0"));
        }
        lines.push("test output::tests::keeps_errors ... ok".to_string());
        for i in 0..9 {
            lines.push(format!("test output::tests::ok_{i} ... ok"));
        }
        let folded = fold_compact(&lines.join("\n"));
        assert!(folded.contains("folded 10 build/compile progress lines"), "{folded}");
        assert!(folded.contains("folded 10 passing test lines"), "{folded}");

        // 3. SignalLevel unit checks
        assert_eq!(classify_signal_line("test result: ok. 10 passed; 0 failed"), SignalLevel::None);
        assert_eq!(
            classify_signal_line("test result: FAILED. 9 passed; 1 failed"),
            SignalLevel::Error
        );
        assert_eq!(classify_signal_line("10 failed"), SignalLevel::Error);
        assert_eq!(
            classify_signal_line("warning: unused variable: error_count"),
            SignalLevel::Warning
        );
        assert_eq!(classify_signal_line("Errors: 0"), SignalLevel::None);

        // 4. Multi-job batch forcing Zoom 2 (<1200B) share preserves failing job's error[E0599]
        let mut batch_jobs = Vec::new();
        let mut batch_results = Vec::new();
        for i in 0..7 {
            batch_jobs.push(BatchJob {
                id: Some(format!("j{i}")),
                cmd: format!("echo big_{i}"),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            });
            let big = (0..120)
                .map(|k| format!("job {i} regular output line {k:03} filler content\n"))
                .collect::<String>();
            batch_results.push(Ok(mk_run(&big)));
        }
        let mut fail_log = String::new();
        for i in 0..30 {
            fail_log.push_str(&format!("warning: field `f{i}` is never read\n"));
        }
        fail_log.push_str("error[E0599]: no method named `bogus` found\n");
        let mut fail_run = mk_run(&fail_log);
        fail_run.exit_code = 1;
        batch_jobs.push(BatchJob {
            id: Some("fail".into()),
            cmd: "cargo check".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        batch_results.push(Ok(fail_run));

        let batch = BatchOutput {
            results: batch_results,
            total_elapsed_ms: 25,
        };
        let rendered = format_budgeted_batch(&batch, &batch_jobs, DEFAULT_BATCH_MAX_OUTPUT_BYTES, false);
        assert!(
            rendered.len() <= DEFAULT_BATCH_MAX_OUTPUT_BYTES,
            "exceeded 8800B: {}B",
            rendered.len()
        );
        assert!(rendered.contains("error[E0599]"), "batch dropped error[E0599]:\n{rendered}");
        if let Some(start) = rendered.find("full batch saved to: ") {
            let rest = &rendered[start + "full batch saved to: ".len()..];
            let end = rest.find(']').unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn go_test_jest_vitest_and_word_boundary_signals() {
        // go test failures
        assert_eq!(classify_signal_line("--- FAIL: TestAdd (0.01s)"), SignalLevel::Error);
        assert_eq!(classify_signal_line("FAIL\texample.com/pkg\t0.123s"), SignalLevel::Error);
        assert_eq!(classify_signal_line("FAIL"), SignalLevel::Error);
        assert!(is_structured_error_line("--- FAIL: TestAdd (0.01s)"));
        assert!(is_structured_error_line("FAIL\texample.com/pkg\t0.123s"));

        // Jest & Vitest failures
        assert_eq!(classify_signal_line("FAIL  src/auth.test.ts"), SignalLevel::Error);
        assert_eq!(classify_signal_line("● AuthService › rejects expired token"), SignalLevel::Error);
        assert_eq!(classify_signal_line("× adds numbers 2ms"), SignalLevel::Error);
        assert_eq!(classify_signal_line("✕ handles null input"), SignalLevel::Error);
        assert!(is_structured_error_line("● AuthService › rejects expired token"));
        assert!(is_structured_error_line("× adds numbers 2ms"));

        // Word-boundary false positives eliminated
        assert_eq!(classify_signal_line("INFO loaded thiserror v2.0.0"), SignalLevel::None);
        assert_eq!(classify_signal_line("DEBUG strerror(0) ok"), SignalLevel::None);
        assert_eq!(classify_signal_line("INFO error_count initialized"), SignalLevel::None);
        assert_eq!(classify_signal_line("INFO nonfatal check passed"), SignalLevel::None);
        assert_eq!(classify_signal_line("INFO hispanic locale loaded"), SignalLevel::None);

        // Real error tokens still caught
        assert_eq!(classify_signal_line("TypeError: undefined is not a function"), SignalLevel::Error);
        assert_eq!(classify_signal_line("2 errors generated."), SignalLevel::Error);
        assert_eq!(classify_signal_line("thread 'main' panicked at src/main.rs:10"), SignalLevel::Error);
    }

    #[test]
    fn short_stdout_huge_stderr_preserves_spill_path() {
        let mut run = mk_run("ok\n");
        let mut big_err = String::new();
        for i in 0..450 {
            big_err.push_str(&format!("worker stderr line {i:04}: processing step\n"));
        }
        big_err.push_str("FatalError: connection reset at stream.rs:55\n");
        run.stderr = big_err;
        run.exit_code = 1;

        let formatted = format_capped_run(&run, 1800, false);
        assert!(formatted.len() <= 1800, "exceeded 1800B: {}", formatted.len());
        assert!(
            formatted.contains("full output saved to:"),
            "spill path dropped on short stdout + huge stderr:\n{formatted}"
        );
        assert!(
            formatted.contains("FatalError: connection reset"),
            "stderr error dropped:\n{formatted}"
        );

        if let Some(start) = formatted.find("full output saved to: ") {
            let rest = &formatted[start + "full output saved to: ".len()..];
            let end = rest.find([' ', ']', '\n']).unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn save_overflow_file_uses_pid_and_lazy_gc() {
        let p = save_overflow_file("overflow payload").unwrap();
        let fname = p.file_name().unwrap().to_str().unwrap();
        let pid_prefix = format!("fastsh-out-{}-", std::process::id());
        assert!(fname.starts_with(&pid_prefix), "missing PID in spill filename: {fname}");
        let _ = std::fs::remove_file(&p);

        // Lazy GC retention test on an isolated directory
        let gc_dir = std::env::temp_dir().join(format!("fastsh_gc_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&gc_dir);
        std::fs::create_dir_all(&gc_dir).unwrap();
        for i in 0..5 {
            std::fs::write(gc_dir.join(format!("fastsh-out-1-1-{i}.txt")), b"old").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        // Cap max_files to 2 so oldest 3 are evicted while newest 2 stay
        gc_overflow_files_in_dir(&gc_dir, 3600, 2);
        let remaining: Vec<_> = std::fs::read_dir(&gc_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(remaining.len(), 2, "expected 2 files kept after GC, got {}", remaining.len());
        let _ = std::fs::remove_dir_all(&gc_dir);
    }

    #[test]
    fn truncate_head_tail_strict_closes_open_fences() {
        let mut md = String::from("# Code Sample\n\n```rust\n");
        for i in 0..80 {
            md.push_str(&format!("let var_{i:02} = {i};\n"));
        }
        md.push_str("```\n\nTrailing summary line.\n");

        for cap in [260usize, 420] {
            let capped = truncate_head_tail_strict(&md, cap, "saved to x.txt");
            assert!(capped.len() <= cap, "exceeded {cap}: {}", capped.len());
            let fence_count = capped.lines().filter(|l| l.trim() == "```" || l.trim().starts_with("```rust")).count();
            assert_eq!(fence_count % 2, 0, "unbalanced fences in {cap}B output:\n{capped}");
        }
    }

    #[test]
    fn budget_frame_and_fit_utf8_fence_safe_invariants() {
        assert_eq!(fit_utf8_fence_safe("hello", 0, CutMode::Head), "");
        assert_eq!(fit_utf8_fence_safe("hello", 0, CutMode::HeadTail), "");

        let fenced = "intro\n```rust\nlet x = \"🦀αβγ\";\nlet y = 2;\n```\n";
        for mode in [CutMode::Head, CutMode::HeadTail] {
            for cap in [4usize, 6, 10, 18, 30, 48] {
                let out = fit_utf8_fence_safe(fenced, cap, mode);
                assert!(out.len() <= cap, "mode {mode:?} cap {cap} exceeded: {}", out.len());
                let opens = out
                    .lines()
                    .filter(|l| l.trim_start().starts_with("```"))
                    .count();
                assert_eq!(opens % 2, 0, "unbalanced fence in {mode:?} {cap}B:\n{out}");
            }
        }

        let tilde_fenced = "header\n~~~~python\nprint('🦀')\nprint('ok')\n";
        for cap in [5usize, 12, 24, 64] {
            let out = fit_utf8_fence_safe(tilde_fenced, cap, CutMode::Head);
            assert!(out.len() <= cap, "tilde cap {cap} exceeded: {}", out.len());
            let opens = out
                .lines()
                .filter(|l| l.trim_start().starts_with("~~~~"))
                .count();
            assert_eq!(opens % 2, 0, "unbalanced tilde fence at {cap}B:\n{out}");
        }

        // BudgetFrame reserves header + footer before budgeting body
        let body = "```rust\n".to_string() + &"let v = 123;\n".repeat(40) + "```";
        let frame = BudgetFrame {
            header: "=== HDR ===\n",
            body: &body,
            footer: "\n[full output saved to: spill.txt]\n[5ms · built-in]",
        };
        let rendered = frame.render(140, CutMode::Head);
        assert!(rendered.len() <= 140, "frame exceeded 140B: {}", rendered.len());
        assert!(rendered.starts_with("=== HDR ==="), "header dropped:\n{rendered}");
        assert!(
            rendered.contains("[full output saved to: spill.txt]\n[5ms · built-in]"),
            "footer dropped:\n{rendered}"
        );
        let fence_cnt = rendered
            .lines()
            .filter(|l| l.trim_start().starts_with("```"))
            .count();
        assert_eq!(fence_cnt % 2, 0, "unbalanced fence in frame:\n{rendered}");

        assert_eq!(truncate_cmd_header("echo   αβγδεζηθ", 8), "echo αβ…");
    }

    #[test]
    fn stream_body_preserves_literal_stderr_marker_in_stdout() {
        let mut stdout = String::new();
        for i in 0..120 {
            stdout.push_str(&format!("stdout line {i:03} padding content\n"));
        }
        stdout.push_str("\n[stderr]\nFAKE_EMBEDDED_STDERR_MARKER\n");
        for i in 120..200 {
            stdout.push_str(&format!("stdout trailing line {i:03} padding\n"));
        }
        let mut run = mk_run(&stdout);
        run.stderr = "FatalError: real stderr failure at io.rs:77\n".to_string();
        run.exit_code = 1;

        let formatted = format_capped_run(&run, 1_200, false);
        assert!(formatted.len() <= 1_200, "got {}B", formatted.len());
        assert!(
            formatted.contains("FatalError: real stderr failure at io.rs:77"),
            "real stderr lost due to embedded marker:\n{formatted}"
        );
        if let Some(start) = formatted.find("full output saved to: ") {
            let rest = &formatted[start + "full output saved to: ".len()..];
            if let Some(end) = rest.find([' ', '\n', '—']) {
                let _ = std::fs::remove_file(rest[..end].trim());
            }
        }
    }

    #[test]
    fn render_source_ref_respects_filtered_and_raw_semantics() {
        let pid = std::process::id();
        let cache_file = std::env::temp_dir().join(format!("fastsh-render-src-{pid}.txt"));
        let full_doc = "# Full Document\n\n## Alpha Section\nContains alpha_secret_token here.\n\n## Beta Section\nContains beta_only_token with [DocLink](https://docs.example.test/sub).\n";
        std::fs::write(&cache_file, full_doc).unwrap();

        // 1. filtered: true must NOT replace filtered body with unfiltered cache
        let filtered_src = SourceRef {
            url: "https://docs.example.test/page".into(),
            cache_path: Some(cache_file.clone()),
            kind: "md".into(),
            query: Some("alpha_secret_token".into()),
            keep_links: false,
            filtered: true,
        };
        let filtered_body = "## Beta Section\nContains beta_only_token.\n";
        let out_filtered = render_source_ref(&filtered_src, filtered_body, 600);
        assert!(
            out_filtered.contains("beta_only_token"),
            "filtered body was lost:\n{out_filtered}"
        );
        assert!(
            !out_filtered.contains("alpha_secret_token"),
            "unfiltered cache leaked past filtered=true:\n{out_filtered}"
        );

        // 2. filtered: false uses cached full body for query re-ranking
        let unfiltered_src = SourceRef {
            filtered: false,
            ..filtered_src
        };
        let out_unfiltered = render_source_ref(&unfiltered_src, "placeholder", 600);
        assert!(
            out_unfiltered.contains("alpha_secret_token"),
            "expected cached query match:\n{out_unfiltered}"
        );

        // 3. kind: "raw" preserves raw markdown links (does not strip same-origin links)
        let raw_src = SourceRef {
            url: "https://docs.example.test/page".into(),
            cache_path: Some(cache_file.clone()),
            kind: "raw".into(),
            query: Some("beta_only_token".into()),
            keep_links: false,
            filtered: false,
        };
        let out_raw = render_source_ref(&raw_src, "placeholder", 600);
        assert!(
            out_raw.contains("https://docs.example.test/sub"),
            "raw mode stripped link:\n{out_raw}"
        );

        let _ = std::fs::remove_file(&cache_file);
    }

    #[test]
    fn strip_ansi_bounds_unterminated_string_and_csi_sequences_without_corrupting_utf8() {
        // 1. Unterminated OSC/DCS/APC/PM/SOS (>4 KiB single line with multibyte UTF-8):
        //    drops only the 2-byte introducer so the UTF-8 payload survives intact.
        let utf8_body = "🦀αβγ-payload-".repeat(320);
        assert!(utf8_body.len() > MAX_ANSI_STRING_SEQ_BYTES);
        for intro in ["\x1b]", "\x1bP", "\x1b_", "\x1b^", "\x1bX"] {
            let raw = format!("pre{intro}{utf8_body}");
            let cleaned = strip_ansi(&raw);
            assert_eq!(cleaned, format!("pre{utf8_body}"), "intro={intro:?}");
            // Truncated short sequence at EOF within 4 KiB is stripped cleanly.
            assert_eq!(strip_ansi(&format!("pre{intro}short-eof")), "pre");
        }

        // 2. Runaway CSI (>256 B) and runaway intermediate escape (>256 B):
        //    drops only the 2-byte introducer; short truncated CSI at EOF is dropped.
        let runaway_csi_body = format!("{}🦀tail", "1;".repeat(160));
        assert!(runaway_csi_body.len() > MAX_CSI_SEQ_BYTES);
        assert_eq!(
            strip_ansi(&format!("A\x1b[{runaway_csi_body}")),
            format!("A{runaway_csi_body}")
        );
        assert_eq!(strip_ansi("A\x1b[31;1"), "A");

        let runaway_inter_body = format!("{}🦀end", " ".repeat(MAX_CSI_SEQ_BYTES + 24));
        assert_eq!(
            strip_ansi(&format!("B\x1b({runaway_inter_body}")),
            format!("B{runaway_inter_body}")
        );
        assert_eq!(strip_ansi("B\x1b((("), "B");

        // 3. Valid BEL-, ST-, and newline-terminated OSC/DCS/APC/PM/SOS sequences.
        assert_eq!(strip_ansi("a\x1b]0;title\x07b"), "ab");
        assert_eq!(
            strip_ansi("a\x1b]8;;https://example.test\x1b\\link\x1b]8;;\x1b\\b"),
            "alinkb"
        );
        assert_eq!(strip_ansi("a\x1bP1$r0 m\x1b\\b"), "ab");
        assert_eq!(strip_ansi("a\x1b_Gi=1;AAAA\x1b\\b"), "ab");
        assert_eq!(strip_ansi("a\x1b^priv\x1b\\b\x1bXsos\x1b\\c"), "abc");
        assert_eq!(strip_ansi("a\x1b]0;unclosed\nb"), "a\nb");
        assert_eq!(strip_ansi("a\x1bPunclosed\nb"), "a\nb");
        assert_eq!(strip_ansi("a\x1b_unclosed\nb"), "a\nb");

        // ST starting at `scan_end - 1` still closes cleanly across the cap boundary.
        let boundary_dcs = format!("x\x1bP{}\x1b\\y", "a".repeat(MAX_ANSI_STRING_SEQ_BYTES - 1));
        assert_eq!(strip_ansi(&boundary_dcs), "xy");
    }

    #[test]
    fn overflow_filename_matcher_and_gc_leaves_unrelated_files_untouched() {
        // Matcher unit checks
        assert!(is_fastsh_overflow_filename("fastsh-out-1234-1700000000000-1.txt"));
        assert!(is_fastsh_overflow_filename("fastsh-out-0-0-0.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-1.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-1700000000000-1-2.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-notes.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-abc-1.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-1700000000000-1a.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out--1700000000000-1.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234--1.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-1700000000000-.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-.txt"));
        assert!(!is_fastsh_overflow_filename("other-1234-1700000000000-1.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-1700000000000-1.log"));

        // Isolated GC directory test
        let gc_dir =
            std::env::temp_dir().join(format!("fastsh_gc_strict_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&gc_dir);
        std::fs::create_dir_all(&gc_dir).unwrap();

        let unrelated = gc_dir.join("fastsh-out-notes.txt");
        let expired_spill = gc_dir.join("fastsh-out-1234-1700000000000-1.txt");
        let fresh_spill = gc_dir.join("fastsh-out-1234-1700000000000-2.txt");

        let old_time = SystemTime::now()
            .checked_sub(Duration::from_secs(3600))
            .unwrap_or(UNIX_EPOCH);
        for p in [&unrelated, &expired_spill] {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(p)
                .unwrap();
            f.write_all(b"old").unwrap();
            f.flush().unwrap();
            f.set_modified(old_time).unwrap();
        }
        std::fs::write(&fresh_spill, b"fresh").unwrap();

        gc_overflow_files_in_dir(&gc_dir, 60, 10);

        assert!(unrelated.exists(), "unrelated fastsh-out-notes.txt should remain untouched");
        assert!(!expired_spill.exists(), "expired overflow file should be deleted");
        assert!(fresh_spill.exists(), "fresh overflow file should be kept");

        let _ = std::fs::remove_dir_all(&gc_dir);
    }
}
