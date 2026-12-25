use std::borrow::Cow;
use std::cell::RefCell;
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
pub const DEFAULT_CONSERVATIVE_MCP_MTU_BYTES: usize = 8_800;
pub const ANTIGRAVITY_MAX_WIRE_BYTES: usize = 9_200;
const MAX_CMD_HEADER_CHARS: usize = 72;
const COMPACT_CMD_HEADER_CHARS: usize = 28;
const OVERFLOW_RETENTION_SECS: u64 = 6 * 3600;
const OVERFLOW_MAX_FILES: usize = 256;
const MAX_ANSI_STRING_SEQ_BYTES: usize = 4096;
const MAX_CSI_SEQ_BYTES: usize = 256;

static OVERFLOW_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn env_max_output_bytes() -> Option<usize> {
    std::env::var("FASTSH_MAX_OUTPUT_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
}

pub fn configured_max_output_bytes(default_bytes: usize) -> usize {
    env_max_output_bytes().unwrap_or(default_bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolKind {
    Run,
    Batch,
    Session,
}

/// Returns the default MCP wire MTU for a normalized client slug.
/// Confirmed large-window hosts (`claude-code`, `claude-desktop`, `codex`, `cursor`)
/// get `16,384 B`; Antigravity and unknown/unidentified clients default conservatively
/// to `8,800 B` so Antigravity's 10 KB inline spill cliff is never crossed accidentally.
pub fn host_default_run_mtu(client: &str) -> usize {
    match client {
        "claude-code" | "claude-desktop" | "codex" | "cursor" => DEFAULT_RUN_MAX_OUTPUT_BYTES,
        _ => DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
    }
}

/// Exact JSON string escape byte length (without surrounding quotes), matching
/// `serde_json::to_string(s).unwrap().len() - 2`.
pub(crate) fn json_escaped_len(s: &str) -> usize {
    let mut total = 0usize;
    for b in s.bytes() {
        total += match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0C => 2,
            0x00..=0x1F => 6,
            _ => 1,
        };
    }
    total
}

/// Returns the Antigravity JSON-escaped wire byte ceiling (`Some(9200)`) when `raw_cap` is
/// enabled and at or below the default conservative `8,800 B` cap, or `None` when capping is
/// disabled (`0`) or the caller explicitly requested `> 8,800 B`.
pub(crate) fn antigravity_wire_cap(raw_cap: usize) -> Option<usize> {
    if raw_cap > 0 && raw_cap <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES {
        Some(ANTIGRAVITY_MAX_WIRE_BYTES)
    } else {
        None
    }
}

fn max_prefix_within_wire_budget(s: &str, limit_wire: usize) -> usize {
    let mut used = 0usize;
    for (idx, ch) in s.char_indices() {
        let mut buf = [0u8; 4];
        let enc = ch.encode_utf8(&mut buf);
        let w = json_escaped_len(enc);
        if used + w > limit_wire {
            return idx;
        }
        used += w;
    }
    s.len()
}

fn trim_utf8_fence_safe_to_wire_budget(text: &str, max_wire_bytes: usize) -> String {
    if max_wire_bytes == 0 {
        return String::new();
    }
    if json_escaped_len(text) <= max_wire_bytes && scan_unclosed_fence(text).is_none() {
        return text.to_string();
    }
    let idx = max_prefix_within_wire_budget(text, max_wire_bytes);
    let prefix = text[..idx].trim_end_matches('\r');
    let Some((open_start, close)) = scan_unclosed_fence(prefix) else {
        return prefix.to_string();
    };
    let close_wire = 2 + json_escaped_len(&close);
    let trimmed = prefix.trim_end_matches(['\r', '\n']);
    if json_escaped_len(trimmed) + close_wire <= max_wire_bytes {
        return format!("{trimmed}\n{close}");
    }
    if max_wire_bytes > close_wire {
        let idx2 = max_prefix_within_wire_budget(prefix, max_wire_bytes - close_wire);
        let prefix2 = prefix[..idx2].trim_end_matches(['\r', '\n']);
        match scan_unclosed_fence(prefix2) {
            None => return prefix2.to_string(),
            Some((_, close2)) => {
                let close2_wire = 2 + json_escaped_len(&close2);
                if json_escaped_len(prefix2) + close2_wire <= max_wire_bytes {
                    return format!("{prefix2}\n{close2}");
                }
            }
        }
    }
    prefix[..open_start]
        .trim_end_matches(['\r', '\n'])
        .to_string()
}

/// Converges `render(budget)` in up to 3 passes so `json_escaped_len(&out) <= max_wire_bytes`
/// without penalizing clean prose, with a UTF-8 + code-fence-safe final trim guarantee.
pub(crate) fn enforce_wire_budget<F: FnMut(usize) -> String>(
    raw_cap: usize,
    max_wire_bytes: usize,
    mut render: F,
) -> String {
    if max_wire_bytes == 0 {
        return String::new();
    }
    let mut budget = raw_cap;
    let mut out = render(budget);
    let mut escaped = json_escaped_len(&out);
    if escaped <= max_wire_bytes {
        return if scan_unclosed_fence(&out).is_some() {
            trim_utf8_fence_safe_to_wire_budget(&out, max_wire_bytes)
        } else {
            out
        };
    }
    if budget == 0 {
        budget = out.len().max(1);
    }
    for _ in 0..3 {
        let effective_base = budget.min(out.len());
        let scaled =
            ((effective_base as u128 * max_wire_bytes as u128) / escaped.max(1) as u128) as usize;
        let next_budget = scaled.min(budget.saturating_sub(1));
        if next_budget == 0 {
            break;
        }
        budget = next_budget;
        out = render(budget);
        escaped = json_escaped_len(&out);
        if escaped <= max_wire_bytes {
            return if scan_unclosed_fence(&out).is_some() {
                trim_utf8_fence_safe_to_wire_budget(&out, max_wire_bytes)
            } else {
                out
            };
        }
    }
    trim_utf8_fence_safe_to_wire_budget(&out, max_wire_bytes)
}

/// Turn-cost budget planner shared across `run`, `run_batch`, and `session`.
/// - Explicit `max_output_bytes` always wins (`0` = unlimited).
/// - `FASTSH_MAX_OUTPUT_BYTES` env override wins next.
/// - Base cap is `host_default_run_mtu(client)` for all 3 tools.
/// - Exact-intent lift (`2x` = `32,768 B`) applies ONLY to exact-read commands (`Slice` / `ExactRead`,
///   or batches where every job is exact-read) on 16 KB hosts; 8,800 B hosts never lift.
pub fn plan_budget(
    client: &str,
    tool: ToolKind,
    all_exact_read: bool,
    explicit: Option<usize>,
    env_override: Option<usize>,
) -> usize {
    if let Some(cap) = explicit {
        return cap;
    }
    if let Some(cap) = env_override {
        return cap;
    }
    let base = host_default_run_mtu(client);
    match tool {
        ToolKind::Run | ToolKind::Batch if all_exact_read && base >= DEFAULT_RUN_MAX_OUTPUT_BYTES => {
            base.saturating_mul(2)
        }
        _ => base,
    }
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

pub fn save_overflow_file_registered(
    text: &str,
) -> Result<(PathBuf, Option<u64>, usize, usize), std::io::Error> {
    save_overflow_file_registered_with_writer(|w| w.write_all(text.as_bytes()))
}

/// Saves `text` without an `@N` handle: for internal files such as `$FILE_<id>` job inputs.
pub fn save_overflow_file(text: &str) -> Result<PathBuf, std::io::Error> {
    save_overflow_file_with_writer(|w| w.write_all(text.as_bytes()))
}

/// Path, `@N` handle, bytes and lines of one saved full output.
type SavedSpill = (PathBuf, Option<u64>, usize, usize);

thread_local! {
    /// `Some` while one tool result is being rendered; holds the file it already saved.
    static SHARED_SPILL: RefCell<Option<Option<SavedSpill>>> = const { RefCell::new(None) };
}

/// Runs every render pass of ONE tool result (budget retries included) so that they all point at
/// the same saved file and `@N` handle instead of saving the full output again on each pass.
pub(crate) fn with_shared_spill<T>(render: impl FnOnce() -> T) -> T {
    struct Restore(Option<Option<SavedSpill>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SHARED_SPILL.set(self.0.take());
        }
    }
    let _restore = Restore(SHARED_SPILL.replace(Some(None)));
    render()
}

/// Renders a tool result within `cap` raw bytes and, for conservative caps, within the
/// JSON-escaped wire ceiling (see [`antigravity_wire_cap`]).
pub(crate) fn render_within_wire<F: FnMut(usize) -> FormattedOutput>(
    cap: usize,
    mut render: F,
) -> FormattedOutput {
    with_shared_spill(|| {
        let mut out = render(cap);
        if let Some(wire_cap) = antigravity_wire_cap(cap) {
            if json_escaped_len(&out.text) > wire_cap {
                let mut spilled = out.spilled;
                out.text = enforce_wire_budget(cap, wire_cap, |b| {
                    let pass = render(b);
                    spilled |= pass.spilled;
                    pass.text
                });
                out.spilled = spilled;
                out.sent_bytes = out.text.len();
            }
        }
        out
    })
}

/// Streams content into a unique spill file and registers it as an `@N` handle.
/// Returns `(path, handle, bytes, lines)`.
pub fn save_overflow_file_registered_with_writer<F>(
    write_fn: F,
) -> Result<(PathBuf, Option<u64>, usize, usize), std::io::Error>
where
    F: FnOnce(&mut dyn Write) -> Result<(), std::io::Error>,
{
    if let Some(saved) = SHARED_SPILL.with_borrow(|s| s.clone().flatten()) {
        return Ok(saved);
    }
    let mut bytes = 0usize;
    let mut newlines = 0usize;
    let mut open_line = false;
    let path = save_overflow_file_with_writer(|w| {
        let mut counted = CountingWriter {
            inner: w,
            bytes: 0,
            newlines: 0,
            open_line: false,
        };
        write_fn(&mut counted)?;
        (bytes, newlines, open_line) = (counted.bytes, counted.newlines, counted.open_line);
        Ok(())
    })?;
    let id = crate::ledger::register_spill(path.clone());
    let saved = (path, id, bytes, newlines + usize::from(open_line));
    SHARED_SPILL.with_borrow_mut(|s| {
        if let Some(slot) = s.as_mut() {
            *slot = Some(saved.clone());
        }
    });
    Ok(saved)
}

struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    bytes: usize,
    newlines: usize,
    open_line: bool,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        let done = &buf[..n];
        self.bytes += n;
        self.newlines += memchr::memchr_iter(b'\n', done).count();
        if let Some(&last) = done.last() {
            self.open_line = last != b'\n';
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Creates a unique file and streams its content through `write_fn`, so callers with
/// several pieces (stdout + stderr, batch jobs) never render a full-body copy just to spill it.
pub fn save_overflow_file_with_writer<F>(write_fn: F) -> Result<PathBuf, std::io::Error>
where
    F: FnOnce(&mut dyn Write) -> Result<(), std::io::Error>,
{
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
    let mut opened: Option<(std::fs::File, PathBuf)> = None;
    for _ in 0..8 {
        let seq = OVERFLOW_SEQ.fetch_add(1, Ordering::Relaxed);
        let save_path = temp_dir.join(format!("fastsh-out-{pid}-{ms}-{seq}.txt"));
        match OpenOptions::new().write(true).create_new(true).open(&save_path) {
            Ok(f) => {
                opened = Some((f, save_path));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }

    let Some((f, save_path)) = opened else {
        return Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to create unique overflow file",
            )
        }));
    };
    let mut w = std::io::BufWriter::with_capacity(64 * 1024, f);
    write_fn(&mut w)?;
    w.flush()?;
    Ok(save_path)
}

/// Strips ANSI/VT CSI, OSC, DCS, APC, PM, SOS, and ISO-2022 escape sequences while preserving plain UTF-8 text.
pub fn strip_ansi(input: &str) -> String {
    strip_ansi_cow(input).into_owned()
}

/// `Cow` variant of [`strip_ansi`]: borrows `input` unchanged when it contains no ESC byte, so
/// the common plain-text path avoids a full copy.
pub fn strip_ansi_cow(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&0x1b) {
        return Cow::Borrowed(input);
    }
    Cow::Owned(strip_ansi_with_offset(input, 0).0)
}

/// Strips ANSI escape sequences from `input` while mapping byte offset `split_byte` in `input`
/// to the corresponding byte offset in the returned cleaned string.
pub(crate) fn strip_ansi_with_offset(input: &str, split_byte: usize) -> (String, usize) {
    let clamped_split = split_byte.min(input.len());
    if !input.as_bytes().contains(&0x1b) {
        return (input.to_string(), clamped_split);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut mapped_split: Option<usize> = None;
    let mut i = 0;
    while i < bytes.len() {
        if mapped_split.is_none() && i >= clamped_split {
            mapped_split = Some(out.len());
        }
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
    let cleaned_split = mapped_split.unwrap_or(out.len());
    let text =
        String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    let mut safe_split = cleaned_split.min(text.len());
    while safe_split > 0 && !text.is_char_boundary(safe_split) {
        safe_split -= 1;
    }
    (text, safe_split)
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

fn close_unclosed_fence_str(s: &str) -> std::borrow::Cow<'_, str> {
    if let Some((_, close)) = scan_unclosed_fence(s) {
        let trimmed = s.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            std::borrow::Cow::Owned(close)
        } else {
            std::borrow::Cow::Owned(format!("{trimmed}\n{close}"))
        }
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

fn close_unclosed_fence(s: String) -> String {
    match close_unclosed_fence_str(&s) {
        Cow::Borrowed(_) => s,
        Cow::Owned(closed) => closed,
    }
}

/// Strict final envelope guard for error messages, session envelopes, and lists:
/// enforces valid UTF-8, balanced Markdown fences, and `len() <= max_bytes` (when > 0)
/// without creating spill files for tiny envelopes. Caps at or below the conservative MTU also
/// stay within the JSON-escaped wire ceiling (see [`antigravity_wire_cap`]).
pub fn cap_strict_envelope(text: String, max_bytes: usize) -> String {
    let capped = cap_strict_envelope_raw(text, max_bytes);
    match antigravity_wire_cap(max_bytes) {
        Some(wire_cap) if json_escaped_len(&capped) > wire_cap => {
            trim_utf8_fence_safe_to_wire_budget(&capped, wire_cap)
        }
        _ => capped,
    }
}

fn cap_strict_envelope_raw(text: String, max_bytes: usize) -> String {
    let cleaned = strip_ansi(&text);
    if max_bytes == 0 {
        return close_unclosed_fence_str(&cleaned).into_owned();
    }
    if cleaned.len() <= max_bytes {
        let closed = close_unclosed_fence_str(&cleaned);
        if closed.len() <= max_bytes {
            return closed.into_owned();
        }
    }
    fit_head_utf8_fence_safe(&cleaned, max_bytes)
}

pub fn cap_mcp_output(text: String, max_bytes: usize) -> String {
    // No ESC byte: reuse the owned input instead of copying it.
    let cleaned = if text.as_bytes().contains(&0x1b) {
        strip_ansi(&text)
    } else {
        text
    };
    if max_bytes == 0 {
        return close_unclosed_fence(cleaned);
    }
    if cleaned.len() <= max_bytes {
        let closed = close_unclosed_fence_str(&cleaned);
        if closed.len() <= max_bytes {
            return closed.into_owned();
        }
        return fit_head_utf8_fence_safe(&cleaned, max_bytes);
    }
    let saved_note = match save_overflow_file_registered(&cleaned) {
        Ok((p, Some(id), bytes, lines)) => {
            let total_lines = lines.max(1);
            let end = 200usize.min(total_lines);
            format!(
                "spilled {bytes}B, {lines} lines → @{id} · next: slice @{id}:1-{end} · grep: rg -n PAT @{id} · file: {}",
                p.display()
            )
        }
        Ok((p, None, bytes, lines)) => {
            format!("spilled {bytes}B, {lines} lines · file: {}", p.display())
        }
        Err(e) => format!("failed to save full output: {e}"),
    };
    truncate_head_tail_strict(&cleaned, max_bytes, &saved_note)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExactReadKind {
    Diff,
    Cat,
    Lines,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OutputCodec {
    Slice,
    Search,
    ExactRead {
        kind: ExactReadKind,
        single_file: Option<String>,
    },
    BuildLog {
        preserve_warnings: bool,
    },
    Auto,
}

impl OutputCodec {
    pub(crate) fn is_exact(&self) -> bool {
        matches!(
            self,
            OutputCodec::Slice | OutputCodec::Search | OutputCodec::ExactRead { .. }
        )
    }

    pub(crate) fn is_exact_read(&self) -> bool {
        matches!(self, OutputCodec::Slice | OutputCodec::ExactRead { .. })
    }

    fn preserve_warnings(&self) -> bool {
        matches!(
            self,
            OutputCodec::BuildLog {
                preserve_warnings: true
            }
        )
    }
}

fn split_shell_top_level(cmd: &str, split_pipes: bool) -> Vec<&str> {
    let bytes = cmd.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut paren_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            b';' | b'\n' if !split_pipes && paren_depth == 0 => {
                let seg = cmd[start..i].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                i += 1;
                start = i;
            }
            b'&' if !split_pipes && paren_depth == 0 && bytes.get(i + 1) == Some(&b'&') => {
                let seg = cmd[start..i].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                i += 2;
                start = i;
            }
            b'|' if paren_depth == 0 => {
                let is_or = bytes.get(i + 1) == Some(&b'|');
                if !split_pipes && is_or {
                    let seg = cmd[start..i].trim();
                    if !seg.is_empty() {
                        parts.push(seg);
                    }
                    i += 2;
                    start = i;
                } else if split_pipes && !is_or {
                    let seg = cmd[start..i].trim();
                    if !seg.is_empty() {
                        parts.push(seg);
                    }
                    i += if bytes.get(i + 1) == Some(&b'&') { 2 } else { 1 };
                    start = i;
                } else {
                    i += if is_or { 2 } else { 1 };
                }
            }
            _ => i += 1,
        }
    }
    let tail = cmd[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn tokenize_stage_without_redirects(stage: &str) -> Vec<String> {
    let mut raw_tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;
    let mut chars = stage.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            has_token = true;
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\\' | '$' | '`') {
                        cur.push(chars.next().unwrap());
                    } else {
                        cur.push(c);
                    }
                } else {
                    cur.push(c);
                }
            } else {
                cur.push(c);
            }
            has_token = true;
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                    has_token = true;
                }
            }
            ch if ch.is_ascii_whitespace() => {
                if has_token {
                    raw_tokens.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            '>' | '<' => {
                let fd_prefix = !cur.is_empty() && cur.bytes().all(|b| b.is_ascii_digit());
                let amp_prefix = cur == "&" && c == '>';
                if has_token && !fd_prefix && !amp_prefix {
                    raw_tokens.push(std::mem::take(&mut cur));
                }
                cur.push(c);
                if matches!(chars.peek(), Some('>' | '&' | '<')) {
                    cur.push(chars.next().unwrap());
                }
                // Consume inline fd/target like `2>&1` or `>/dev/null` as part of this redirect token
                while let Some(&p) = chars.peek() {
                    if p.is_ascii_whitespace() || matches!(p, '>' | '<') {
                        break;
                    }
                    cur.push(chars.next().unwrap());
                }
                raw_tokens.push(std::mem::take(&mut cur));
                has_token = false;
            }
            _ => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        raw_tokens.push(cur);
    }

    let mut out = Vec::with_capacity(raw_tokens.len());
    let mut skip_next = false;
    for tok in raw_tokens {
        if skip_next {
            skip_next = false;
            continue;
        }
        let is_bare_redir = matches!(
            tok.as_str(),
            ">" | ">>" | "<" | "<<" | "&>" | "&>>" | "1>" | "1>>" | "2>" | "2>>" | "<>"
        );
        if is_bare_redir {
            skip_next = true;
            continue;
        }
        let is_attached_redir = tok.starts_with(['>', '<'])
            || tok.starts_with("&>")
            || tok.split_once(['>', '<']).is_some_and(|(lhs, _)| {
                !lhs.is_empty() && lhs.bytes().all(|b| b.is_ascii_digit())
            });
        if is_attached_redir {
            continue;
        }
        out.push(tok);
    }
    out
}

fn is_env_assignment_tok(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty()
        && k.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn normalize_cmd_verb(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let low = base.to_ascii_lowercase();
    low.strip_suffix(".exe")
        .or_else(|| low.strip_suffix(".cmd"))
        .or_else(|| low.strip_suffix(".bat"))
        .unwrap_or(&low)
        .to_string()
}

fn args_request_warnings(args: &[String], env_has_warnings: bool) -> bool {
    if env_has_warnings {
        return true;
    }
    let mut prev_cap_d = false;
    for a in args {
        let low = a.to_ascii_lowercase();
        if prev_cap_d {
            prev_cap_d = false;
            if low == "warnings" || low.starts_with("clippy::") {
                return true;
            }
        }
        if low == "--warnings"
            || low == "-dwarnings"
            || low.starts_with("--max-warnings")
            || a.starts_with("-W")
            || low.contains("clippy::")
        {
            return true;
        }
        if a == "-D" {
            prev_cap_d = true;
        }
    }
    false
}

fn first_subcommand_skipping<'a>(
    args: &'a [String],
    flags_with_val: &[&str],
) -> Option<(usize, &'a str)> {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return None;
        }
        if flags_with_val.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') || a.starts_with('+') {
            i += 1;
            continue;
        }
        return Some((i, a));
    }
    None
}

pub(crate) fn classify_command_codec(cmd: &str) -> OutputCodec {
    let cmds = split_shell_top_level(cmd, false);
    let Some(&last_cmd) = cmds.last() else {
        return OutputCodec::Auto;
    };
    let stages = split_shell_top_level(last_cmd, true);
    let Some(&final_stage) = stages.last() else {
        return OutputCodec::Auto;
    };
    let tokens = tokenize_stage_without_redirects(final_stage);
    if tokens.is_empty() {
        return OutputCodec::Auto;
    }

    let mut idx = 0usize;
    let mut env_has_warnings = false;
    loop {
        while idx < tokens.len() && is_env_assignment_tok(&tokens[idx]) {
            let low = tokens[idx].to_ascii_lowercase();
            if low.contains("warnings") || low.contains("clippy::") {
                env_has_warnings = true;
            }
            idx += 1;
        }
        if idx >= tokens.len() {
            return OutputCodec::Auto;
        }
        let v = normalize_cmd_verb(&tokens[idx]);
        match v.as_str() {
            "env" => {
                idx += 1;
                while idx < tokens.len() {
                    if tokens[idx] == "-u" || tokens[idx] == "-C" {
                        idx += 2;
                    } else if tokens[idx].starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "command" | "exec" | "nohup" | "time" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    idx += 1;
                }
            }
            "nice" => {
                idx += 1;
                if tokens.get(idx).is_some_and(|t| t == "-n") {
                    idx += 2;
                } else if tokens.get(idx).is_some_and(|t| t.starts_with('-')) {
                    idx += 1;
                }
            }
            "stdbuf" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let take_val = matches!(tokens[idx].as_str(), "-i" | "-o" | "-e");
                    idx += if take_val { 2 } else { 1 };
                }
            }
            "timeout" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let take_val = matches!(tokens[idx].as_str(), "-k" | "-s" | "--kill-after" | "--signal");
                    idx += if take_val { 2 } else { 1 };
                }
                if idx < tokens.len() {
                    idx += 1; // duration arg
                }
            }
            _ => break,
        }
    }
    if idx >= tokens.len() {
        return OutputCodec::Auto;
    }

    let verb = normalize_cmd_verb(&tokens[idx]);
    let args = &tokens[idx + 1..];

    match verb.as_str() {
        "slice" => OutputCodec::Slice,
        "rg" | "grep" | "egrep" | "fgrep" | "ripgrep" => OutputCodec::Search,
        "diff" => OutputCodec::ExactRead {
            kind: ExactReadKind::Diff,
            single_file: None,
        },
        "outline" | "fd" | "find" | "ls" | "dir" | "head" | "tail" | "nl" => {
            OutputCodec::ExactRead {
                kind: ExactReadKind::Lines,
                single_file: None,
            }
        }
        "cat" => {
            let mut squeezes = false;
            let mut files: Vec<&str> = Vec::new();
            let mut after_dd = false;
            for a in args {
                if !after_dd && a == "--" {
                    after_dd = true;
                    continue;
                }
                if !after_dd && a.starts_with('-') && a.len() > 1 {
                    if a == "-s" || a == "--squeeze-blank" {
                        squeezes = true;
                    }
                    continue;
                }
                files.push(a.as_str());
            }
            let single_file = if !squeezes && files.len() == 1 && files[0] != "-" {
                Some(files[0].to_string())
            } else {
                None
            };
            OutputCodec::ExactRead {
                kind: ExactReadKind::Cat,
                single_file,
            }
        }
        "git" => {
            let sub = first_subcommand_skipping(
                args,
                &["-C", "-c", "--git-dir", "--work-tree", "--namespace"],
            )
            .map(|(_, s)| s);
            match sub {
                Some("grep") => OutputCodec::Search,
                Some("diff" | "show") => OutputCodec::ExactRead {
                    kind: ExactReadKind::Diff,
                    single_file: None,
                },
                Some("status" | "ls-files" | "blame" | "log") => OutputCodec::ExactRead {
                    kind: ExactReadKind::Lines,
                    single_file: None,
                },
                _ => OutputCodec::Auto,
            }
        }
        "cargo" => {
            let sub = first_subcommand_skipping(
                args,
                &["-C", "--manifest-path", "--color", "--config", "--target-dir"],
            )
            .map(|(_, s)| s);
            match sub {
                Some("clippy") => OutputCodec::BuildLog {
                    preserve_warnings: true,
                },
                Some(
                    "test" | "t" | "nextest" | "build" | "b" | "check" | "c" | "run" | "r"
                    | "bench" | "doc" | "rustc" | "fix" | "install",
                ) => OutputCodec::BuildLog {
                    preserve_warnings: args_request_warnings(args, env_has_warnings),
                },
                _ => OutputCodec::Auto,
            }
        }
        "go" => {
            let sub = first_subcommand_skipping(args, &["-C"]).map(|(_, s)| s);
            match sub {
                Some("vet") => OutputCodec::BuildLog {
                    preserve_warnings: true,
                },
                Some("test" | "build" | "run" | "generate" | "install") => OutputCodec::BuildLog {
                    preserve_warnings: args_request_warnings(args, env_has_warnings),
                },
                _ => OutputCodec::Auto,
            }
        }
        "rustc" | "pytest" | "py.test" | "vitest" | "jest" | "mocha" | "ava" | "tsc" | "javac"
        | "gcc" | "g++" | "clang" | "clang++" | "cl" | "msbuild" | "make" | "cmake" | "ninja"
        | "bazel" | "gradle" | "gradlew" | "mvn" | "mvnw" | "dotnet" | "ctest" => {
            OutputCodec::BuildLog {
                preserve_warnings: args_request_warnings(args, env_has_warnings),
            }
        }
        "eslint" | "ruff" | "flake8" | "mypy" | "pylint" | "pyright" | "biome" | "oxlint"
        | "golangci-lint" | "clippy-driver" => OutputCodec::BuildLog {
            preserve_warnings: true,
        },
        "npm" | "pnpm" | "yarn" | "bun" | "npx" | "pnpx" | "uv" | "poetry" => {
            let sub = first_subcommand_skipping(args, &["-C", "--prefix", "--dir", "--cwd"]);
            match sub {
                Some((sub_idx, s)) => {
                    let s_low = s.to_ascii_lowercase();
                    let script = if s_low == "run" || s_low == "exec" {
                        args.get(sub_idx + 1)
                            .map(|x| x.to_ascii_lowercase())
                            .unwrap_or_default()
                    } else {
                        s_low.clone()
                    };
                    if matches!(
                        script.as_str(),
                        "lint" | "eslint" | "ruff" | "flake8" | "mypy" | "pylint" | "pyright"
                            | "biome" | "oxlint"
                    ) || script.starts_with("lint:")
                    {
                        OutputCodec::BuildLog {
                            preserve_warnings: true,
                        }
                    } else if matches!(
                        script.as_str(),
                        "test" | "build" | "check" | "typecheck" | "tsc" | "vitest" | "jest"
                            | "pytest" | "mocha"
                    ) || script.starts_with("test:")
                        || script.starts_with("build:")
                    {
                        OutputCodec::BuildLog {
                            preserve_warnings: args_request_warnings(args, env_has_warnings),
                        }
                    } else {
                        OutputCodec::Auto
                    }
                }
                None => OutputCodec::Auto,
            }
        }
        "python" | "python3" | "py" => {
            if let Some(m_pos) = args.iter().position(|a| a == "-m") {
                if let Some(mod_name) = args.get(m_pos + 1).map(|s| s.to_ascii_lowercase()) {
                    if matches!(
                        mod_name.as_str(),
                        "mypy" | "ruff" | "flake8" | "pylint" | "pyright"
                    ) {
                        return OutputCodec::BuildLog {
                            preserve_warnings: true,
                        };
                    }
                    if matches!(mod_name.as_str(), "pytest" | "unittest") {
                        return OutputCodec::BuildLog {
                            preserve_warnings: args_request_warnings(args, env_has_warnings),
                        };
                    }
                }
            }
            OutputCodec::Auto
        }
        _ => OutputCodec::Auto,
    }
}

/// Cleaned stdout/stderr of one run. Plain (ANSI-free, unfolded) streams borrow straight from
/// the `RunOutput` so formatting never copies a multi-MB body just to inspect it.
#[derive(Debug, Clone)]
pub(crate) struct StreamBody<'a> {
    pub stdout: Cow<'a, str>,
    pub stderr: Cow<'a, str>,
}

impl<'a> StreamBody<'a> {
    pub(crate) fn from_run_for_codec(
        out: &'a RunOutput,
        compact: bool,
        codec: &OutputCodec,
    ) -> Self {
        let fold_stdout = compact && !codec.is_exact();
        let clean_stream = |raw: &'a str, do_fold: bool| -> Cow<'a, str> {
            if raw.is_empty() {
                return Cow::Borrowed("");
            }
            let cleaned = strip_ansi_cow(raw);
            if do_fold {
                Cow::Owned(fold_compact(&cleaned))
            } else {
                cleaned
            }
        };
        Self {
            stdout: clean_stream(&out.stdout, fold_stdout),
            stderr: clean_stream(&out.stderr, compact),
        }
    }

    pub(crate) fn from_error(err: &str) -> Self {
        Self {
            stdout: Cow::Owned(format!("{err}\n")),
            stderr: Cow::Borrowed(""),
        }
    }

    /// Visits the exact pieces of the combined `stdout` / `[stderr]` / `stderr` rendering in
    /// order and returns its line count (the number of `\n` bytes emitted).
    fn try_for_each_combined_piece<E>(
        &self,
        mut emit: impl FnMut(&str) -> Result<(), E>,
    ) -> Result<usize, E> {
        let mut lines = 0usize;
        let mut piece = |s: &str| -> Result<(), E> {
            lines += s.bytes().filter(|&b| b == b'\n').count();
            emit(s)
        };
        if !self.stdout.is_empty() {
            piece(&self.stdout)?;
            if !self.stdout.ends_with('\n') {
                piece("\n")?;
            }
        }
        if !self.stderr.is_empty() {
            if !self.stdout.is_empty() {
                piece("[stderr]\n")?;
            }
            piece(&self.stderr)?;
            if !self.stderr.ends_with('\n') {
                piece("\n")?;
            }
        }
        Ok(lines)
    }

    /// Streams the combined rendering (same bytes as [`Self::render_combined`]) into `out`,
    /// returning its line count.
    pub(crate) fn write_combined_to<W: Write + ?Sized>(
        &self,
        out: &mut W,
    ) -> Result<usize, std::io::Error> {
        self.try_for_each_combined_piece(|s| out.write_all(s.as_bytes()))
    }

    /// Line count of the combined rendering without building it.
    pub(crate) fn combined_line_count(&self) -> usize {
        match self.try_for_each_combined_piece(|_| Ok::<(), std::convert::Infallible>(())) {
            Ok(lines) => lines,
            Err(never) => match never {},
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
        match self.try_for_each_combined_piece(|s| {
            out.push_str(s);
            Ok::<(), std::convert::Infallible>(())
        }) {
            Ok(lines) => lines,
            Err(never) => match never {},
        }
    }

    pub(crate) fn render_combined(&self) -> String {
        let mut out = String::with_capacity(self.combined_len());
        self.push_combined_into(&mut out);
        out
    }
}

/// Lines of the cached document that come before `body`, the part a filtered `fetch`
/// (`--section`, `--lines`) printed, so jump hints name lines of the document. 0 if `body` is
/// not a run of document lines (`--find`, `--query`) or its place is ambiguous.
fn filtered_line_offset(src: &SourceRef, body: &str) -> usize {
    const PROBE_LINES: usize = 64;
    let Some(full) = web::read_cached_display_body(
        &src.url,
        src.kind == "raw",
        src.keep_links,
        src.cache_path.as_deref(),
    ) else {
        return 0;
    };
    let shown = ["\n\n[showing lines ", "\n\n[truncated at "]
        .iter()
        .filter_map(|note| body.rfind(note))
        .min()
        .map_or(body, |end| &body[..end]);
    let doc: Vec<&str> = full.lines().collect();
    let part: Vec<&str> = shown.lines().collect();
    if part.is_empty() || part.len() > doc.len() {
        return 0;
    }
    let probe = &part[..part.len().min(PROBE_LINES)];
    let mut starts: Vec<usize> = (0..=doc.len() - part.len())
        .filter(|&at| doc[at..].starts_with(probe))
        .collect();
    if starts.len() > 1 {
        starts.retain(|&at| doc[at..].starts_with(&part));
    }
    match starts[..] {
        [only] => only,
        _ => 0,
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
            let offset = filtered_line_offset(src, body);
            digest::extract_query_chunks(body, q, budget, kind_hint, offset, &hint)
        }
    } else {
        let offset = if src.filtered {
            filtered_line_offset(src, body)
        } else {
            0
        };
        digest::smart_digest(body, budget, kind_hint, offset, &hint)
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
    format_capped_run_measured_for_cmd(out, None, max_bytes, compact).text
}

#[cfg(test)]
pub fn format_capped_run_for_cmd(
    out: &RunOutput,
    cmd: &str,
    max_bytes: usize,
    compact: bool,
) -> String {
    format_capped_run_measured_for_cmd(out, Some(cmd), max_bytes, compact).text
}

pub fn format_capped_run_measured(
    out: &RunOutput,
    max_bytes: usize,
    compact: bool,
) -> FormattedOutput {
    format_capped_run_measured_for_cmd(out, None, max_bytes, compact)
}

pub fn format_capped_run_measured_for_cmd(
    out: &RunOutput,
    cmd: Option<&str>,
    max_bytes: usize,
    compact: bool,
) -> FormattedOutput {
    let codec = cmd.map(classify_command_codec).unwrap_or(OutputCodec::Auto);
    let streams = StreamBody::from_run_for_codec(out, compact, &codec);
    let timing_footer = out.timing_footer();
    let body_len = streams.combined_len();
    let sep_len = usize::from(body_len > 0 && !streams.ends_with_newline());
    let raw_bytes = body_len + sep_len + timing_footer.len();

    if max_bytes == 0 || raw_bytes <= max_bytes {
        let body_raw = streams.render_combined();
        let body_closed = close_unclosed_fence_str(&body_raw);
        let need_sep = !body_closed.is_empty() && !body_closed.ends_with('\n');
        let total_len = body_closed.len() + usize::from(need_sep) + timing_footer.len();
        if max_bytes == 0 || total_len <= max_bytes {
            let mut text = String::with_capacity(total_len);
            text.push_str(&body_closed);
            if need_sep {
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
    }

    let is_web_source = out.source_ref.is_some();
    let reserved_footer = if streams.is_empty() {
        timing_footer.clone()
    } else {
        format!("\n{timing_footer}")
    };
    let body_budget = max_bytes.saturating_sub(reserved_footer.len());

    let digested_body = if body_budget >= 32 {
        digest_for_run_with_codec(out, &streams, &codec, body_budget)
    } else {
        String::new()
    };

    let cut_mode = if codec.is_exact() {
        CutMode::Head
    } else {
        CutMode::HeadTail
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
        .render(max_bytes, cut_mode)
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
        .render(max_bytes, cut_mode)
    };

    let sent_bytes = text.len();
    FormattedOutput {
        text,
        raw_bytes,
        sent_bytes,
        spilled: !is_web_source,
    }
}

fn spill_footer_for_hint(hint: &JumpHint, next_start: usize) -> String {
    match hint {
        JumpHint::SpillFile {
            path,
            is_batch: false,
            handle: Some(id),
            bytes,
            lines,
        } => format!(
            "\n{}",
            crate::ledger::format_spill_footer(*id, *bytes, *lines, next_start, path)
        ),
        JumpHint::SpillFile {
            path,
            is_batch: false,
            handle: None,
            ..
        } => format!("\n[full output saved to: {path}]"),
        _ => String::new(),
    }
}

fn shell_quote_slice_target(file: &str, start: usize, end: usize) -> String {
    let needs_quote = file.is_empty()
        || file.bytes().any(|b| {
            b.is_ascii_whitespace()
                || matches!(
                    b,
                    b'\'' | b'"' | b'$' | b'`' | b'&' | b'|' | b';' | b'(' | b')' | b'<' | b'>'
                )
        });
    if needs_quote {
        let escaped = file.replace('\'', "'\"'\"'");
        format!("'{escaped}:{start}-{end}'")
    } else {
        format!("{file}:{start}-{end}")
    }
}

#[derive(Debug, Clone)]
struct SliceSection<'a> {
    file: &'a str,
    start_line: usize,
    end_line: usize,
    past_eof: bool,
    header_idx: usize,
    body_start_idx: usize,
    body_end_idx: usize,
}

fn parse_slice_header_line(line: &str) -> Option<(&str, usize, usize, bool)> {
    let inner = line.strip_prefix("==> ")?.strip_suffix(" <==")?;
    let (spec_part, meta_part) = inner.rsplit_once(" (of ")?;
    let past_eof = meta_part.contains("past EOF");
    let colon = spec_part.rfind(':')?;
    let file = &spec_part[..colon];
    let range = &spec_part[colon + 1..];
    if file.is_empty() {
        return None;
    }
    let (s_str, e_str) = range.split_once('-')?;
    let start = s_str.trim().parse::<usize>().ok()?;
    let end = e_str.trim().parse::<usize>().ok()?;
    Some((file, start, end, past_eof))
}

fn parse_slice_sections<'a>(lines: &[&'a str]) -> Vec<SliceSection<'a>> {
    let mut raw: Vec<(usize, &'a str, usize, usize, bool)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if let Some((file, s, e, past_eof)) = parse_slice_header_line(line) {
            raw.push((idx, file, s, e, past_eof));
        }
    }
    let mut sections = Vec::with_capacity(raw.len());
    for i in 0..raw.len() {
        let (header_idx, file, start_line, end_line, past_eof) = raw[i];
        let body_start_idx = header_idx + 1;
        let next_hdr = raw.get(i + 1).map(|r| r.0).unwrap_or(lines.len());
        let body_end_idx = if past_eof {
            body_start_idx.min(next_hdr)
        } else {
            let expected = end_line.saturating_sub(start_line).saturating_add(1);
            let capped = body_start_idx.saturating_add(expected).min(next_hdr);
            // Exclude the single blank separator line between multi-target sections if present.
            if next_hdr < lines.len() && capped == next_hdr && next_hdr > body_start_idx && lines[next_hdr - 1].is_empty() {
                next_hdr - 1
            } else {
                capped
            }
        };
        sections.push(SliceSection {
            file,
            start_line,
            end_line,
            past_eof,
            header_idx,
            body_start_idx,
            body_end_idx,
        });
    }
    sections
}

pub(crate) fn split_lines_with_eol(s: &str) -> Vec<(&str, &str)> {
    s.split_inclusive('\n')
        .map(|seg| {
            if let Some(body) = seg.strip_suffix("\r\n") {
                (body, "\r\n")
            } else if let Some(body) = seg.strip_suffix('\n') {
                (body, "\n")
            } else {
                (seg, "")
            }
        })
        .collect()
}

fn render_lines_with_eol(lines: &[(&str, &str)]) -> String {
    let cap: usize = lines.iter().map(|(b, e)| b.len() + e.len()).sum();
    let mut out = String::with_capacity(cap);
    for &(b, e) in lines {
        out.push_str(b);
        out.push_str(e);
    }
    out
}

fn join_body_and_footer(body: &str, marker: &str, spill_footer: &str) -> String {
    if body.is_empty() {
        if !marker.is_empty() {
            format!("{marker}{spill_footer}")
        } else {
            spill_footer.trim_start_matches('\n').to_string()
        }
    } else if body.ends_with('\n') {
        if !marker.is_empty() {
            format!("{body}{marker}{spill_footer}")
        } else if spill_footer.is_empty() {
            body.to_string()
        } else {
            format!("{body}{}", spill_footer.trim_start_matches('\n'))
        }
    } else if !marker.is_empty() {
        format!("{body}\n{marker}{spill_footer}")
    } else {
        format!("{body}{spill_footer}")
    }
}

fn take_lossless_line_prefix(lines: &[(&str, &str)], byte_cap: usize) -> (usize, String) {
    if byte_cap == 0 || lines.is_empty() {
        return (0, String::new());
    }
    let mut out = String::new();
    let mut kept = 0usize;
    let mut line_end_offsets = Vec::new();
    for &(body, eol) in lines {
        let add = body.len() + eol.len();
        if out.len() + add > byte_cap {
            break;
        }
        out.push_str(body);
        out.push_str(eol);
        kept += 1;
        line_end_offsets.push(out.len());
    }
    if kept == 0 {
        if !lines[0].0.is_empty() && lines[0].0.len() <= byte_cap {
            let full_first = fit_head_utf8_fence_safe(lines[0].0, byte_cap);
            if full_first.len() == lines[0].0.len() && scan_unclosed_fence(&full_first).is_none() {
                return (1, full_first);
            }
        }
        // A clipped first line is NOT a fully kept line: keep `kept == 0` so `continue: slice`
        // never skips undisplayed content on line 1.
        let head = fit_head_utf8_fence_safe(lines[0].0, byte_cap);
        return (0, head);
    }
    // Close any open markdown code fence without exceeding `byte_cap`.
    if (out.contains("```") || out.contains("~~~")) && scan_unclosed_fence(&out).is_some() {
        while kept > 0 {
            match scan_unclosed_fence(&out) {
                None => break,
                Some((_, close)) => {
                    let sep = if out.ends_with('\n') { "" } else { "\n" };
                    if out.len() + sep.len() + close.len() <= byte_cap {
                        out.push_str(sep);
                        out.push_str(&close);
                        break;
                    }
                    kept -= 1;
                    let prev_end = if kept > 0 {
                        line_end_offsets[kept - 1]
                    } else {
                        0
                    };
                    out.truncate(prev_end);
                }
            }
        }
        if out.is_empty() {
            let head = fit_head_utf8_fence_safe(lines[0].0, byte_cap);
            return (0, head);
        }
    }
    (kept, out)
}

fn build_slice_cursor(
    sections: &[SliceSection<'_>],
    kept_lines: usize,
    max_cursor_bytes: usize,
) -> (usize, String) {
    // Avoid leaving an orphan `==> file:s-e <==` header with 0 body lines beneath it.
    let mut eff_kept = kept_lines;
    for sec in sections {
        if eff_kept == sec.body_start_idx && !sec.past_eof && sec.body_end_idx > sec.body_start_idx {
            eff_kept = sec.header_idx;
            break;
        }
    }

    let mut cut_label: Option<String> = None;
    let mut rem_targets: Vec<String> = Vec::new();
    let mut last_completed: Option<(&str, usize)> = None;

    for sec in sections {
        if sec.past_eof {
            continue;
        }
        if eff_kept >= sec.body_end_idx {
            last_completed = Some((sec.file, sec.end_line));
            continue;
        }
        if eff_kept > sec.body_start_idx {
            let shown = eff_kept - sec.body_start_idx;
            let last_src = sec.start_line + shown - 1;
            let next_src = last_src + 1;
            cut_label = Some(format!("truncated at L{last_src}/{}", sec.end_line));
            if next_src <= sec.end_line {
                rem_targets.push(shell_quote_slice_target(sec.file, next_src, sec.end_line));
            }
        } else {
            if cut_label.is_none() {
                if let Some((prev_f, prev_e)) = last_completed {
                    cut_label = Some(format!("truncated after {prev_f}:L{prev_e}"));
                } else {
                    cut_label = Some(format!("truncated before {}:L{}", sec.file, sec.start_line));
                }
            }
            rem_targets.push(shell_quote_slice_target(sec.file, sec.start_line, sec.end_line));
        }
    }

    if rem_targets.is_empty() {
        return (eff_kept, String::new());
    }
    let prefix = format!(
        "[{} — continue: slice ",
        cut_label.unwrap_or_else(|| "truncated".to_string())
    );
    let mut targets_str = String::new();
    let mut included = 0usize;
    let avail = max_cursor_bytes.saturating_sub(prefix.len() + 24);
    for t in &rem_targets {
        let sep = usize::from(!targets_str.is_empty());
        if included > 0 && targets_str.len() + sep + t.len() > avail {
            break;
        }
        if sep > 0 {
            targets_str.push(' ');
        }
        targets_str.push_str(t);
        included += 1;
    }
    let omitted_targets = rem_targets.len().saturating_sub(included);
    let cursor = if omitted_targets > 0 {
        format!("{prefix}{targets_str} (+{omitted_targets} more target(s))]")
    } else {
        format!("{prefix}{targets_str}]")
    };
    (eff_kept, cursor)
}

fn format_slice_overflow(text: &str, budget: usize, hint: &JumpHint) -> String {
    if budget == 0 || text.len() <= budget {
        return text.to_string();
    }
    let lines_with_eol = split_lines_with_eol(text);
    let lines: Vec<&str> = lines_with_eol.iter().map(|&(b, _)| b).collect();
    let sections = parse_slice_sections(&lines);
    if sections.is_empty() {
        return format_exact_read_overflow(text, &ExactReadKind::Lines, None, budget, hint);
    }

    let initial_spill_footer = spill_footer_for_hint(hint, 1);
    let cursor_cap = (budget / 4).clamp(96, 360);
    let mut reserve = initial_spill_footer.len() + cursor_cap.min(180) + 8;
    let mut fitting: Option<String> = None;

    for _ in 0..3 {
        let body_cap = budget.saturating_sub(reserve);
        if body_cap < 24 {
            break;
        }
        let (kept_raw, mut body) = take_lossless_line_prefix(&lines_with_eol, body_cap);
        let (eff_kept, mut cursor) = build_slice_cursor(&sections, kept_raw, cursor_cap);
        // A section header fit but its first body line alone exceeds the budget (e.g. a minified
        // 10 KB line 1): dropping the orphan header would emit 0 body bytes plus a self-referential
        // `continue: slice file:1-N` cursor that can never make progress. Clip that line instead
        // and point the cursor past it.
        let clipped_first = sections
            .iter()
            .find(|s| {
                eff_kept == s.header_idx
                    && kept_raw == s.body_start_idx
                    && !s.past_eof
                    && s.body_end_idx > s.body_start_idx
                    && s.body_start_idx < lines.len()
            })
            .and_then(|sec| {
                let prefix = render_lines_with_eol(&lines_with_eol[..sec.body_start_idx]);
                let sep = if prefix.is_empty() || prefix.ends_with('\n') {
                    ""
                } else {
                    "\n"
                };
                let line_cap = body_cap.checked_sub(prefix.len() + sep.len())?;
                if line_cap < 16 {
                    return None;
                }
                let clipped = fit_head_utf8_fence_safe(lines[sec.body_start_idx], line_cap);
                if clipped.is_empty() {
                    return None;
                }
                let (_, next_cursor) =
                    build_slice_cursor(&sections, sec.body_start_idx + 1, cursor_cap);
                let next_cursor = match next_cursor.strip_prefix('[') {
                    Some(rest) => format!("[L{} clipped mid-line; {rest}", sec.start_line),
                    None => format!("[truncated mid-line at {}:L{}]", sec.file, sec.start_line),
                };
                Some((format!("{prefix}{sep}{clipped}"), next_cursor))
            });
        if let Some((clipped_body, next_cursor)) = clipped_first {
            body = clipped_body;
            cursor = next_cursor;
        } else if eff_kept < kept_raw {
            // Trim orphan trailing header & preceding blank separator line.
            let mut trimmed_kept = eff_kept;
            while trimmed_kept > 0 && lines[trimmed_kept - 1].is_empty() {
                trimmed_kept -= 1;
            }
            let (_, rebuilt) =
                take_lossless_line_prefix(&lines_with_eol[..trimmed_kept], body_cap);
            body = rebuilt;
        }
        let spill_footer = spill_footer_for_hint(hint, eff_kept.saturating_add(1));
        let candidate = join_body_and_footer(&body, &cursor, &spill_footer);
        let footer_len = candidate.len().saturating_sub(body.len());
        if candidate.len() <= budget {
            // If we left noticeable slack because initial reserve was conservative, tighten once.
            let slack = budget - candidate.len();
            if slack > 48 && reserve > footer_len + 6 {
                reserve = footer_len + 6;
                fitting = Some(candidate);
                continue;
            }
            return candidate;
        }
        reserve = footer_len + 12;
    }
    if let Some(candidate) = fitting {
        return candidate;
    }

    let spill_footer = initial_spill_footer;

    let footer = if spill_footer.is_empty() {
        "[slice output truncated]".to_string()
    } else {
        format!("[slice output truncated]{spill_footer}")
    };
    BudgetFrame {
        header: "",
        body: text.trim_end_matches('\n'),
        footer: &format!("\n{footer}"),
    }
    .render(budget, CutMode::Head)
}

fn extract_grep_file_prefix(line: &str) -> Option<&str> {
    if line.is_empty() || line == "--" || line.starts_with(char::is_whitespace) {
        return None;
    }
    let bytes = line.as_bytes();
    let scan_start = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        3
    } else {
        0
    };
    let rel_colon = line[scan_start..].find(':')?;
    let colon = scan_start + rel_colon;
    let cand = &line[..colon];
    let rest = &line[colon + 1..];
    if cand.is_empty()
        || cand.len() > 260
        || cand.bytes().all(|b| b.is_ascii_digit())
        || cand.contains(['\t', '"', '\''])
    {
        return None;
    }
    // Check `file:123:match` (strongest signal, works even for extensionless files like `Makefile`)
    let has_line_num_after = rest.split_once(':').is_some_and(|(num, _)| {
        !num.is_empty() && num.len() <= 8 && num.bytes().all(|b| b.is_ascii_digit())
    });
    if has_line_num_after {
        return Some(cand);
    }
    // Otherwise accept path-shaped prefixes (`dir/file`, `file.rs`) without spaces (unless path has separator)
    let has_sep = cand.contains('/') || cand.contains('\\');
    let has_ext = cand
        .rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.is_empty() && !ext.is_empty() && ext.len() <= 12 && ext.bytes().all(|b| b.is_ascii_alphanumeric()));
    if (has_sep || (has_ext && !cand.contains(' '))) && !rest.is_empty() {
        return Some(cand);
    }
    None
}

fn is_grep_file_prefixed(lines: &[&str]) -> bool {
    let mut checked = 0usize;
    let mut hits = 0usize;
    for l in lines {
        if l.is_empty() || *l == "--" {
            continue;
        }
        checked += 1;
        if extract_grep_file_prefix(l).is_some() {
            hits += 1;
        }
        if checked >= 24 {
            break;
        }
    }
    checked > 0 && hits * 100 / checked >= 60
}

fn format_search_remaining_summary(
    rem_lines: &[&str],
    kept: usize,
    total_lines: usize,
    file_prefixed: bool,
    max_bytes: usize,
) -> String {
    if rem_lines.is_empty() {
        return String::new();
    }
    if !file_prefixed {
        return format!(
            "... [truncated at line {kept}/{total_lines} — +{} more line(s)]",
            rem_lines.len()
        );
    }
    let mut counts: std::collections::HashMap<&str, (usize, usize)> = std::collections::HashMap::new();
    let mut total_matches = 0usize;
    for (ord, l) in rem_lines.iter().enumerate() {
        if l.is_empty() || *l == "--" {
            continue;
        }
        total_matches += 1;
        let key = extract_grep_file_prefix(l).unwrap_or("(other)");
        counts
            .entry(key)
            .and_modify(|(c, _)| *c += 1)
            .or_insert((1, ord));
    }
    if total_matches == 0 || counts.is_empty() {
        return format!(
            "... [truncated at line {kept}/{total_lines} — +{} more line(s)]",
            rem_lines.len()
        );
    }
    let mut ranked: Vec<(&str, usize, usize)> = counts
        .into_iter()
        .map(|(f, (c, ord))| (f, c, ord))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));

    let file_count = ranked.len();
    let header = format!("... +{total_matches} more match(es) across {file_count} file(s): ");
    if max_bytes <= header.len() + 12 {
        return format!("... +{total_matches} more match(es) across {file_count} file(s)");
    }
    let mut out = header;
    let mut shown = 0usize;
    let tail_reserve = 26usize;
    for (file, cnt, _) in &ranked {
        let entry = format!("{file} ({cnt})");
        let sep = if shown > 0 { ", " } else { "" };
        if shown > 0 && out.len() + sep.len() + entry.len() + tail_reserve > max_bytes {
            break;
        }
        if shown == 0 && out.len() + entry.len() > max_bytes {
            return format!("... +{total_matches} more match(es) across {file_count} file(s)");
        }
        out.push_str(sep);
        out.push_str(&entry);
        shown += 1;
    }
    let omitted = file_count.saturating_sub(shown);
    if omitted > 0 {
        out.push_str(&format!(", +{omitted} more file(s)"));
    }
    out
}

// Reserve roughly a third of the match bytes for complete trailing lines.
// A long final match can borrow up to half, without displacing a first
// match that would otherwise fit. Never show a detached fragment of a path.
fn search_preview_tail<'a>(
    text: &'a str,
    lines: &[(&str, &str)],
    budget: usize,
) -> (usize, Cow<'a, str>) {
    let first_len = lines[0].0.len() + lines[0].1.len();
    let limit = if first_len <= budget {
        (budget / 2).min(budget - first_len)
    } else {
        budget / 2
    };
    let mut start = lines.len();
    let mut bytes = 0;
    let mut suffix_len = 0;
    for (i, &(body, eol)) in lines.iter().enumerate().rev() {
        let next = bytes + body.len() + eol.len();
        if next > limit || (suffix_len > 0 && next > budget / 3) {
            break;
        }
        bytes = next;
        if !body.trim().is_empty() && body != "--" {
            start = i;
            suffix_len = bytes;
        }
    }
    if suffix_len > 0 {
        let tail = close_unclosed_fence_str(&text[text.len() - suffix_len..]);
        if tail.len() <= limit {
            return (start, tail);
        }
    }
    (lines.len(), Cow::Borrowed(""))
}

fn format_search_overflow(text: &str, budget: usize, hint: &JumpHint) -> String {
    if budget == 0 || text.len() <= budget {
        return text.to_string();
    }
    let lines_with_eol = split_lines_with_eol(text);
    let lines: Vec<&str> = lines_with_eol.iter().map(|&(b, _)| b).collect();
    let total_lines = lines.len();
    let file_prefixed = is_grep_file_prefixed(&lines);
    let est_spill_footer = spill_footer_for_hint(hint, total_lines.max(1));
    let usable = budget.saturating_sub(est_spill_footer.len());
    if usable < 48 {
        return fit_head_utf8_fence_safe(text, budget);
    }

    let hist_cap = if usable >= 600 {
        (usable / 4).clamp(160, 1_800)
    } else {
        (usable / 3).max(64)
    };
    // Both passes must count only the hidden middle. The spill cursor is
    // still the first missing line, regardless of how much tail is shown.
    let (tail_start, tail) =
        search_preview_tail(text, &lines_with_eol, usable.saturating_sub(hist_cap + 3));
    let lines = &lines[..tail_start];
    let lines_with_eol = &lines_with_eol[..tail_start];
    let usable = usable.saturating_sub(tail.len() + usize::from(!tail.is_empty()));
    let initial_prefix_cap = usable.saturating_sub(hist_cap + 2);
    let (mut kept, mut body) = take_lossless_line_prefix(lines_with_eol, initial_prefix_cap);
    let mut summary = format_search_remaining_summary(
        &lines[kept..],
        kept,
        total_lines,
        file_prefixed,
        hist_cap,
    );

    // Reclaim unused histogram space when remaining files fit in a short summary.
    let sep_len = usize::from(!body.is_empty() && !body.ends_with('\n') && !summary.is_empty());
    let used = body.len() + sep_len + summary.len();
    if used + 128 < usable && kept < tail_start {
        let expanded_cap = usable.saturating_sub(summary.len() + 32);
        let (k2, b2) = take_lossless_line_prefix(lines_with_eol, expanded_cap);
        if k2 > kept {
            let s2 = format_search_remaining_summary(
                &lines[k2..],
                k2,
                total_lines,
                file_prefixed,
                usable.saturating_sub(b2.len() + 2),
            );
            let sep2 = usize::from(!b2.is_empty() && !b2.ends_with('\n') && !s2.is_empty());
            let cand_len = b2.len() + sep2 + s2.len();
            if cand_len <= usable {
                kept = k2;
                body = b2;
                summary = s2;
            }
        }
    }

    if !tail.is_empty() {
        summary.push('\n');
        summary.push_str(&tail);
    }
    let spill_footer = spill_footer_for_hint(hint, kept.saturating_add(1));
    let footer = if summary.ends_with('\n') {
        spill_footer.trim_start_matches('\n')
    } else {
        &spill_footer
    };
    let out = join_body_and_footer(&body, &summary, footer);
    if out.len() > budget {
        let without_spill = join_body_and_footer(&body, &summary, "");
        if without_spill.len() <= budget {
            without_spill
        } else {
            fit_head_utf8_fence_safe(&out, budget)
        }
    } else {
        out
    }
}

const MAX_OUTLINE_ITEMS: usize = 12;
const MAX_DIFF_FILES: usize = 6;
const MAX_SUMMARY_ITEM_CHARS: usize = 72;

fn has_outline_rules_ext(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "py"
            | "pyi"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "luau"
            | "lua"
            | "go"
            | "c"
            | "cpp"
            | "cc"
            | "h"
            | "hpp"
            | "cs"
            | "java"
            | "kt"
            | "kts"
            | "rb"
            | "md"
            | "markdown"
    )
}

fn truncate_summary_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Summarizes code declarations found in omitted trailing lines of a `cat` spill.
pub(crate) fn summarize_omitted_code_outline(
    omitted_lines: &[&str],
    file_path: &str,
    first_omitted_line: usize,
    max_bytes: usize,
) -> Option<String> {
    if omitted_lines.is_empty() || max_bytes < 64 {
        return None;
    }
    let ext = std::path::Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    if !has_outline_rules_ext(&ext) {
        return None;
    }

    let mut items: Vec<String> = Vec::new();
    let mut total_found = 0usize;
    for (idx, &raw) in omitted_lines.iter().enumerate() {
        if !crate::builtins_code::is_outline_line(&ext, raw) {
            continue;
        }
        total_found += 1;
        if items.len() < MAX_OUTLINE_ITEMS {
            let line_no = first_omitted_line + idx;
            let trimmed = truncate_summary_chars(raw.trim(), MAX_SUMMARY_ITEM_CHARS);
            items.push(format!("L{line_no}: {trimmed}"));
        }
    }
    if items.is_empty() {
        return None;
    }

    let mut out = format!("[omitted outline ({total_found} symbols):");
    let mut shown = 0usize;
    for item in &items {
        let sep = if shown == 0 { " " } else { " | " };
        if out.len() + sep.len() + item.len() + 16 > max_bytes {
            break;
        }
        out.push_str(sep);
        out.push_str(item);
        shown += 1;
    }
    if shown == 0 {
        return None;
    }
    let remaining = total_found.saturating_sub(shown);
    if remaining > 0 {
        out.push_str(&format!(" (+{remaining} more)"));
    }
    out.push(']');
    if out.len() <= max_bytes {
        Some(out)
    } else {
        None
    }
}

#[derive(Default)]
struct DiffFileStat<'a> {
    path: &'a str,
    adds: usize,
    dels: usize,
}

fn parse_unified_hunk_counts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (ranges, _) = rest.split_once(" @@")?;
    let (old_spec, new_spec) = ranges.split_once(" +")?;
    let parse_count = |spec: &str| -> Option<usize> {
        match spec.split_once(',') {
            Some((start, cnt)) => {
                let _ = start.parse::<usize>().ok()?;
                cnt.parse::<usize>().ok()
            }
            None => {
                let _ = spec.parse::<usize>().ok()?;
                Some(1)
            }
        }
    };
    Some((parse_count(old_spec)?, parse_count(new_spec)?))
}

fn clean_diff_header_path(raw: &str) -> &str {
    let before_tab = raw.split('\t').next().unwrap_or(raw).trim();
    let unquoted = before_tab
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(before_tab);
    unquoted.strip_prefix("b/").unwrap_or(unquoted)
}

fn parse_git_diff_b_path(rest: &str) -> &str {
    if let Some((_, b_side)) = rest.rsplit_once(" b/") {
        return b_side.trim_end_matches('"');
    }
    let tok = rest.split_whitespace().nth(1).unwrap_or(rest);
    clean_diff_header_path(tok)
}

fn select_or_push_diff_file<'a>(files: &mut Vec<DiffFileStat<'a>>, path: &'a str) {
    if files.last().is_some_and(|f| f.path == path) {
        return;
    }
    if let Some(pos) = files.iter().position(|f| f.path == path) {
        if pos + 1 != files.len() {
            let item = files.remove(pos);
            files.push(item);
        }
        return;
    }
    files.push(DiffFileStat {
        path,
        adds: 0,
        dels: 0,
    });
}

#[allow(dead_code)]
pub(crate) fn summarize_omitted_diff(omitted_lines: &[&str], max_bytes: usize) -> Option<String> {
    summarize_omitted_diff_from(omitted_lines, 0, max_bytes)
}

/// Summarizes omitted unified diff lines (`kept..all_lines.len()`), tracking active file headers
/// and exact hunk line counts from line 0 so SQL `--- comment` lines inside hunks are never
/// misread as file headers and both `git diff` and fastsh plain `---`/`+++` headers are counted.
fn summarize_omitted_diff_from(
    all_lines: &[&str],
    kept: usize,
    max_bytes: usize,
) -> Option<String> {
    if kept >= all_lines.len() || max_bytes < 48 {
        return None;
    }
    let mut files: Vec<DiffFileStat<'_>> = Vec::new();
    let mut active_file: Option<&str> = None;
    let mut pending_git_header = false;
    let mut old_rem = 0usize;
    let mut new_rem = 0usize;
    let mut orphan_adds = 0usize;
    let mut orphan_dels = 0usize;
    let mut omitted_hunks = 0usize;

    let mut i = 0usize;
    while i < all_lines.len() {
        let line = all_lines[i];
        let in_omitted = i >= kept;
        let in_hunk = old_rem > 0 || new_rem > 0;

        if !in_hunk {
            if let Some(rest) = line.strip_prefix("diff --git ") {
                let path = parse_git_diff_b_path(rest);
                active_file = Some(path);
                pending_git_header = true;
                if in_omitted {
                    select_or_push_diff_file(&mut files, path);
                }
                i += 1;
                continue;
            }
            if let (Some(old_hdr), Some(new_hdr)) = (
                line.strip_prefix("--- "),
                all_lines.get(i + 1).and_then(|s| s.strip_prefix("+++ ")),
            ) {
                let candidate = clean_diff_header_path(new_hdr);
                let path = if candidate == "/dev/null" {
                    let old_clean = clean_diff_header_path(old_hdr);
                    old_clean.strip_prefix("a/").unwrap_or(old_clean)
                } else {
                    candidate
                };
                if !path.is_empty() {
                    active_file = Some(path);
                    pending_git_header = false;
                    if in_omitted || (i + 1) >= kept {
                        select_or_push_diff_file(&mut files, path);
                    }
                }
                i += 2;
                continue;
            }
            if let Some(new_hdr) = pending_git_header
                .then(|| line.strip_prefix("+++ "))
                .flatten()
            {
                let candidate = clean_diff_header_path(new_hdr);
                if candidate != "/dev/null" && !candidate.is_empty() {
                    active_file = Some(candidate);
                    if in_omitted {
                        select_or_push_diff_file(&mut files, candidate);
                    }
                }
                pending_git_header = false;
                i += 1;
                continue;
            }
            if let Some((o, n)) = parse_unified_hunk_counts(line) {
                old_rem = o;
                new_rem = n;
                pending_git_header = false;
                if in_omitted {
                    omitted_hunks += 1;
                    if let Some(path) = active_file {
                        select_or_push_diff_file(&mut files, path);
                    }
                }
                i += 1;
                continue;
            }
            // Fallback for truncated or headerless unified diff fragments starting mid-hunk.
            if in_omitted && line.starts_with('+') && !line.starts_with("+++") {
                if let Some(path) = active_file {
                    select_or_push_diff_file(&mut files, path);
                    files.last_mut().unwrap().adds += 1;
                } else {
                    orphan_adds += 1;
                }
            } else if in_omitted && line.starts_with('-') && !line.starts_with("---") {
                if let Some(path) = active_file {
                    select_or_push_diff_file(&mut files, path);
                    files.last_mut().unwrap().dels += 1;
                } else {
                    orphan_dels += 1;
                }
            }
            i += 1;
            continue;
        }

        // Inside an active `@@ -old +new @@` hunk: lines beginning with `-` (even `--- sql`)
        // or `+` (even `+++ divider`) are content lines, never file headers!
        if line.starts_with("\\ ") {
            i += 1;
            continue;
        }
        if line.starts_with('-') && old_rem > 0 {
            old_rem -= 1;
            if in_omitted {
                if let Some(path) = active_file {
                    select_or_push_diff_file(&mut files, path);
                    files.last_mut().unwrap().dels += 1;
                } else {
                    orphan_dels += 1;
                }
            }
            i += 1;
            continue;
        }
        if line.starts_with('+') && new_rem > 0 {
            new_rem -= 1;
            if in_omitted {
                if let Some(path) = active_file {
                    select_or_push_diff_file(&mut files, path);
                    files.last_mut().unwrap().adds += 1;
                } else {
                    orphan_adds += 1;
                }
            }
            i += 1;
            continue;
        }
        if (line.starts_with(' ') || line.is_empty()) && old_rem > 0 && new_rem > 0 {
            old_rem -= 1;
            new_rem -= 1;
            i += 1;
            continue;
        }
        // Unexpected line before hunk counts reached zero (e.g. truncated diff): exit hunk and re-evaluate.
        old_rem = 0;
        new_rem = 0;
    }

    if files.is_empty() {
        if orphan_adds == 0 && orphan_dels == 0 && omitted_hunks == 0 {
            return None;
        }
        let s = format!(
            "[omitted diff summary: +{orphan_adds}/-{orphan_dels} lines across {omitted_hunks} hunk(s)]"
        );
        return (s.len() <= max_bytes).then_some(s);
    }

    let mut out = if omitted_hunks > 0 {
        format!(
            "[omitted diff summary: {} file(s), {omitted_hunks} hunk(s) — ",
            files.len()
        )
    } else {
        format!("[omitted diff summary: {} file(s) — ", files.len())
    };
    let mut shown = 0usize;
    for stat in files.iter().take(MAX_DIFF_FILES) {
        let entry = format!("{} (+{}/-{})", stat.path, stat.adds, stat.dels);
        let sep = if shown == 0 { "" } else { ", " };
        if out.len() + sep.len() + entry.len() + 14 > max_bytes {
            break;
        }
        out.push_str(sep);
        out.push_str(&entry);
        shown += 1;
    }
    if shown == 0 {
        return None;
    }
    let extra = files.len().saturating_sub(shown);
    if extra > 0 {
        out.push_str(&format!(", +{extra} more"));
    }
    out.push(']');
    (out.len() <= max_bytes).then_some(out)
}

fn format_exact_read_overflow(
    text: &str,
    kind: &ExactReadKind,
    single_file: Option<&str>,
    budget: usize,
    hint: &JumpHint,
) -> String {
    if budget == 0 || text.len() <= budget {
        return text.to_string();
    }
    let lines_with_eol = split_lines_with_eol(text);
    let lines: Vec<&str> = lines_with_eol.iter().map(|&(b, _)| b).collect();
    let total_lines = lines.len();
    let initial_spill_footer = spill_footer_for_hint(hint, total_lines.max(1));

    // Reserve `continue: slice` + spill path FIRST. Optional summary slack (`min(budget/5, 420)`)
    // is reserved only when the budget has comfortable room for real body content + base footer;
    // if the combined candidate overflows, the summary is ALWAYS dropped first.
    let summary_slack_cap = (budget / 5).min(420);
    let base_reserve_est = initial_spill_footer.len() + 96;
    let mut want_summary = matches!(kind, ExactReadKind::Cat | ExactReadKind::Diff)
        && summary_slack_cap >= 64
        && budget >= base_reserve_est + summary_slack_cap + 64;
    let mut reserve = if want_summary {
        base_reserve_est + summary_slack_cap
    } else {
        initial_spill_footer.len() + 112
    };

    for _ in 0..4 {
        let body_cap = budget.saturating_sub(reserve);
        if body_cap < 16 {
            if want_summary {
                want_summary = false;
                reserve = initial_spill_footer.len() + 96;
                continue;
            }
            break;
        }
        let (kept, body) = take_lossless_line_prefix(&lines_with_eol, body_cap);
        let spill_footer = spill_footer_for_hint(hint, kept.saturating_add(1));
        let rem = total_lines.saturating_sub(kept);
        let base_marker = if rem == 0 {
            String::new()
        } else {
            match (kind, single_file) {
                (ExactReadKind::Cat, Some(file)) => {
                    let target = shell_quote_slice_target(file, kept + 1, total_lines);
                    if kept > 0 {
                        format!("[truncated at L{kept}/{total_lines} — continue: slice {target}]")
                    } else if !body.is_empty() {
                        format!(
                            "[L1 clipped mid-line (0/{total_lines} full lines) — continue: slice {target}]"
                        )
                    } else {
                        format!("[truncated before L1/{total_lines} — continue: slice {target}]")
                    }
                }
                _ => format!("[truncated at line {kept}/{total_lines} (+{rem} more lines)]"),
            }
        };

        let base_cand = join_body_and_footer(&body, &base_marker, &spill_footer);
        let base_footer_len = base_cand.len().saturating_sub(body.len());
        if base_cand.len() > budget {
            // Base candidate itself exceeded budget: drop any summary ambition and reserve exact base footer.
            want_summary = false;
            reserve = base_footer_len + 12;
            continue;
        }

        // Base (`continue: slice` + spill path) fits! Now attach summary ONLY if it fits within slack.
        let avail_for_summary = (budget - base_cand.len())
            .saturating_sub(1)
            .min(summary_slack_cap);
        let summary_opt = if rem > 0 && avail_for_summary >= 48 {
            match (kind, single_file) {
                (ExactReadKind::Cat, Some(file)) => summarize_omitted_code_outline(
                    &lines[kept..],
                    file,
                    kept + 1,
                    avail_for_summary,
                ),
                (ExactReadKind::Diff, _) => {
                    summarize_omitted_diff_from(&lines, kept, avail_for_summary)
                }
                _ => None,
            }
        } else {
            None
        };

        if let Some(summary) = summary_opt {
            let combined_marker = if base_marker.is_empty() {
                summary
            } else {
                format!("{base_marker}\n{summary}")
            };
            let with_summary = join_body_and_footer(&body, &combined_marker, &spill_footer);
            if with_summary.len() <= budget {
                let full_footer_len = with_summary.len().saturating_sub(body.len());
                let slack = budget - with_summary.len();
                if slack > 128 && reserve > full_footer_len + 6 {
                    reserve = full_footer_len + 6;
                    continue;
                }
                return with_summary;
            }
            // Summary overflowed -> drop summary FIRST; `base_cand` already fits `<= budget`!
            return base_cand;
        }

        // No summary produced (or no room for summary): reclaim any over-reserved summary slack for body!
        let slack = budget - base_cand.len();
        if (want_summary || slack > 128) && reserve > base_footer_len + 6 {
            want_summary = false;
            reserve = base_footer_len + 6;
            continue;
        }
        return base_cand;
    }

    if let (ExactReadKind::Cat, Some(file)) = (kind, single_file) {
        let target = shell_quote_slice_target(file, 1, total_lines);
        let min_marker = format!("[truncated at L0/{total_lines} — continue: slice {target}]");
        let min_with_spill = format!("{min_marker}{initial_spill_footer}");
        if min_with_spill.len() <= budget {
            return BudgetFrame {
                header: "",
                body: text.trim_end_matches(['\r', '\n']),
                footer: &format!("\n{min_with_spill}"),
            }
            .render(budget, CutMode::Head);
        }
        if min_marker.len() <= budget {
            return min_marker;
        }
    }

    BudgetFrame {
        header: "",
        body: text.trim_end_matches('\n'),
        footer: &format!("\n[truncated]{initial_spill_footer}"),
    }
    .render(budget, CutMode::Head)
}

fn count_stream_diagnostics(text: &str) -> (usize, usize) {
    let mut errs = 0usize;
    let mut warns = 0usize;
    let mut lower_buf = String::with_capacity(256);
    for line in text.lines() {
        let tr = line.trim();
        if tr.is_empty() {
            continue;
        }
        let sig = analyze_signal_line_with_buf(tr, &mut lower_buf);
        if sig.is_chatter_or_pass {
            continue;
        }
        match sig.level {
            SignalLevel::Error => errs += 1,
            SignalLevel::Warning => warns += 1,
            SignalLevel::None => {}
        }
    }
    (errs, warns)
}

fn render_exact_stdout_body(
    stdout_part: &str,
    codec: &OutputCodec,
    budget: usize,
    hint: &JumpHint,
) -> String {
    match codec {
        OutputCodec::Slice => format_slice_overflow(stdout_part, budget, hint),
        OutputCodec::Search => format_search_overflow(stdout_part, budget, hint),
        OutputCodec::ExactRead { kind, single_file } => {
            format_exact_read_overflow(stdout_part, kind, single_file.as_deref(), budget, hint)
        }
        _ => fit_head_utf8_fence_safe(stdout_part, budget),
    }
}

const MIN_SPLIT_STREAM_BYTES: usize = 240;

fn digest_local_output_with_codec(
    streams: &StreamBody,
    codec: &OutputCodec,
    exit_failed: bool,
    budget: usize,
    line_offset: usize,
    hint: &JumpHint,
) -> String {
    if budget == 0 {
        return String::new();
    }
    let log_policy = digest::BuildLogPolicy {
        exit_failed,
        preserve_warnings: codec.preserve_warnings(),
        force_fold_warnings: false,
    };

    // Exact-read / search / slice commands NEVER pass stdout through `BuildLog` or middle-folding.
    if codec.is_exact() {
        let mut rendered = if streams.has_both_streams() && budget >= MIN_SPLIT_STREAM_BYTES {
            let stdout_part: &str = &streams.stdout;
            let stderr_part: &str = &streams.stderr;
            let marker = "\n[stderr]\n";
            let stderr_cap = (budget / 4).min(stderr_part.len() + 24).max(80).min(budget / 3);
            let stderr_rendered = if stderr_part.len() <= stderr_cap {
                stderr_part.trim_end_matches('\n').to_string()
            } else {
                fit_head_utf8_fence_safe(stderr_part, stderr_cap)
            };
            let spill_footer = spill_footer_for_hint(hint, 1);
            let stdout_budget = budget.saturating_sub(
                stderr_rendered.len() + marker.len() + spill_footer.len() + 2,
            );
            let stdout_rendered = if stdout_part.len() <= stdout_budget {
                stdout_part.trim_end_matches('\n').to_string()
            } else {
                render_exact_stdout_body(stdout_part, codec, stdout_budget, &JumpHint::None)
            };
            format!(
                "{}{}{}{}",
                stdout_rendered.trim_end_matches('\n'),
                marker,
                stderr_rendered,
                spill_footer
            )
        } else if !streams.stdout.is_empty() {
            render_exact_stdout_body(&streams.stdout, codec, budget, hint)
        } else {
            // Empty stdout, non-empty stderr (e.g. slice/rg CLI error)
            format_exact_read_overflow(
                &streams.stderr,
                &ExactReadKind::Lines,
                None,
                budget,
                hint,
            )
        };
        if rendered.len() > budget {
            rendered = fit_head_utf8_fence_safe(&rendered, budget);
        }
        return rendered;
    }

    let is_build_log_cmd = matches!(codec, OutputCodec::BuildLog { .. });
    // "log" is only for known build and test tools. Any other failed command prints ordinary text
    // whose start and end matter as much as its error lines.
    let kind_hint = if is_build_log_cmd {
        Some("log")
    } else if exit_failed {
        Some("failed")
    } else {
        None
    };

    let mut rendered = if streams.has_both_streams() && budget >= MIN_SPLIT_STREAM_BYTES {
        let stdout_part: &str = &streams.stdout;
        let stderr_part: &str = &streams.stderr;
        let marker = "\n[stderr]\n";
        let stdout_newlines = stdout_part.bytes().filter(|&b| b == b'\n').count()
            + usize::from(!stdout_part.ends_with('\n'));
        let stderr_line_offset = line_offset + stdout_newlines + 1;

        let (stdout_errs, _) = count_stream_diagnostics(stdout_part);
        let (stderr_errs, stderr_warns) = count_stream_diagnostics(stderr_part);

        // Cross-stream failure-first policy:
        // If stderr only has warnings (0 errors) while stdout has errors (or a passing build log
        // overflowed on stderr warnings without warning-audit intent), collapse stderr to a 1-line
        // counter so stdout (e.g. `cargo test` FAILED panic/assertion diff) gets ~95% of the MTU.
        let collapse_warning_only_stderr = stderr_errs == 0
            && stderr_warns > 0
            && !log_policy.preserve_warnings
            && (stdout_errs > 0 || (is_build_log_cmd && !exit_failed));

        if collapse_warning_only_stderr {
            let stderr_rendered = format!(
                "[{stderr_warns} warning(s) on stderr folded — re-run with clippy/--warnings or inspect spill file]"
            );
            let stdout_budget = budget.saturating_sub(stderr_rendered.len() + marker.len() + 2);
            let stdout_rendered = if stdout_part.len() <= stdout_budget {
                stdout_part.trim_end_matches('\n').to_string()
            } else if is_build_log_cmd {
                digest::digest_build_log_strict(
                    stdout_part,
                    stdout_budget,
                    line_offset,
                    hint,
                    log_policy,
                )
            } else {
                digest::smart_digest_with_policy(
                    stdout_part,
                    stdout_budget,
                    kind_hint.or((stdout_errs > 0).then_some("failed")),
                    line_offset,
                    hint,
                    log_policy,
                )
            };
            format!(
                "{}{}{}",
                stdout_rendered.trim_end_matches('\n'),
                marker,
                stderr_rendered
            )
        } else {
            // Prioritize whichever stream carries errors; when stdout has errors and stderr is
            // warning-heavy (e.g. cargo test's 90 warnings + trailing `error: test failed`),
            // give stderr a compact log cap so warnings fold and stdout gets ~85%+ of budget.
            let stderr_max_share = if stdout_errs > 0 && stderr_warns > stderr_errs * 2 {
                (budget * 30 / 100).max(240)
            } else if stdout_errs == 0
                && (stderr_errs > 0 || ((exit_failed || log_policy.preserve_warnings) && stderr_warns > 0))
            {
                (budget * 78 / 100).max(240)
            } else {
                budget / 2
            };
            let stderr_budget = stderr_max_share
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
            let fold_stderr_warns = is_build_log_cmd
                && stderr_warns >= 5
                && !log_policy.preserve_warnings
                && (stdout_errs > 0 || stderr_errs > 0);
            let stderr_policy = digest::BuildLogPolicy {
                exit_failed: exit_failed && stdout_errs == 0,
                preserve_warnings: log_policy.preserve_warnings,
                force_fold_warnings: fold_stderr_warns,
            };
            let stderr_rendered = if stderr_part.len() <= stderr_budget && !fold_stderr_warns {
                stderr_part.trim_end_matches('\n').to_string()
            } else if is_build_log_cmd {
                digest::digest_build_log_strict(
                    stderr_part,
                    stderr_budget,
                    stderr_line_offset,
                    stderr_hint,
                    stderr_policy,
                )
            } else {
                digest::smart_digest_with_policy(
                    stderr_part,
                    stderr_budget,
                    Some("failed"),
                    stderr_line_offset,
                    stderr_hint,
                    stderr_policy,
                )
            };
            let stdout_budget = budget.saturating_sub(stderr_rendered.len() + marker.len() + 2);
            if stdout_budget >= 64 {
                let stdout_hint = if matches!(stderr_hint, JumpHint::None) {
                    hint
                } else {
                    &JumpHint::None
                };
                let stdout_rendered = if stdout_part.len() <= stdout_budget {
                    stdout_part.trim_end_matches('\n').to_string()
                } else if is_build_log_cmd {
                    digest::digest_build_log_strict(
                        stdout_part,
                        stdout_budget,
                        line_offset,
                        stdout_hint,
                        log_policy,
                    )
                } else {
                    digest::smart_digest_with_policy(
                        stdout_part,
                        stdout_budget,
                        kind_hint,
                        line_offset,
                        stdout_hint,
                        log_policy,
                    )
                };
                format!(
                    "{}{}{}",
                    stdout_rendered.trim_end_matches('\n'),
                    marker,
                    stderr_rendered
                )
            } else {
                let stderr_only = if stderr_part.len() > budget.saturating_sub(10) {
                    digest::smart_digest_with_policy(
                        stderr_part,
                        budget.saturating_sub(10),
                        kind_hint.or(Some("failed")),
                        stderr_line_offset,
                        hint,
                        log_policy,
                    )
                } else {
                    stderr_rendered
                };
                format!("[stderr]\n{stderr_only}")
            }
        }
    } else {
        // Single stream: digest it in place (same text `render_combined` would build) and only
        // copy when a trailing newline must be added. Both stream shapes keep the same
        // failure-first `log_policy` (e.g. `-D warnings` keeps warnings inline).
        let single: &str = if streams.stdout.is_empty() {
            &streams.stderr
        } else {
            &streams.stdout
        };
        let combined: Cow<'_, str> = if !streams.has_both_streams()
            && (single.is_empty() || single.ends_with('\n'))
        {
            Cow::Borrowed(single)
        } else {
            Cow::Owned(streams.render_combined())
        };
        if is_build_log_cmd {
            digest::digest_build_log_strict(&combined, budget, line_offset, hint, log_policy)
        } else {
            digest::smart_digest_with_policy(
                &combined,
                budget,
                kind_hint,
                line_offset,
                hint,
                log_policy,
            )
        }
    };

    if let JumpHint::SpillFile {
        path,
        is_batch: false,
        ..
    } = hint
    {
        if !rendered.contains(path.as_str()) {
            let spill_line = spill_footer_for_hint(hint, 1);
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

fn digest_for_run_with_codec(
    out: &RunOutput,
    streams: &StreamBody,
    codec: &OutputCodec,
    body_budget: usize,
) -> String {
    if body_budget == 0 {
        return String::new();
    }
    let rendered = if let Some(ref src) = out.source_ref {
        let body = streams.render_combined();
        render_source_ref(src, &body, body_budget)
    } else {
        // Stream stdout/stderr straight into the spill file (no full-body render copy).
        let hint = match save_overflow_file_registered_with_writer(|w| {
            streams.write_combined_to(w)?;
            Ok(())
        }) {
            Ok((p, id, bytes, lines)) => JumpHint::SpillFile {
                path: p.display().to_string(),
                is_batch: false,
                handle: id,
                bytes,
                lines,
            },
            Err(_) => JumpHint::None,
        };
        let exit_failed = out.exit_code != 0 || out.timed_out;
        digest_local_output_with_codec(streams, codec, exit_failed, body_budget, 0, &hint)
    };
    let mode = if codec.is_exact() {
        CutMode::Head
    } else {
        CutMode::HeadTail
    };
    if rendered.len() > body_budget {
        fit_utf8_fence_safe(&rendered, body_budget, mode)
    } else {
        rendered
    }
}

/// Bytes of body every unreserved `run_batch` job keeps before sibling reservations are
/// honored (bodies this short also stay verbatim in the tight-budget fallback).
const BATCH_MIN_VISIBLE_BYTES: usize = 256;

struct BatchBudgetPlan {
    /// Byte cap assigned to each job's body (`>= body_lens[i]` renders verbatim).
    alloc: Vec<usize>,
    /// Reserved byte floor granted to each job (`> 0` only when the job opted into
    /// `reserve_output_bytes`, produced non-empty output and the budget had room).
    reserved: Vec<usize>,
}

fn allocate_batch_body_budgets(
    body_lens: &[usize],
    requests: &[usize],
    body_budget: usize,
) -> BatchBudgetPlan {
    let n = body_lens.len();
    if n == 0 {
        return BatchBudgetPlan {
            alloc: Vec::new(),
            reserved: Vec::new(),
        };
    }

    let need: Vec<usize> = body_lens
        .iter()
        .zip(requests.iter())
        .map(|(&len, &req)| req.min(len))
        .collect();
    let total_need: usize = need.iter().copied().fold(0usize, usize::saturating_add);

    // Default allocation (no opt-in reservations): keep existing two-pass water-filling exact.
    if total_need == 0 {
        let mut locked = vec![None::<usize>; n];
        let mut rem = body_budget;
        let mut remaining = n;
        loop {
            if remaining == 0 {
                break;
            }
            let fair_share = rem / remaining;
            let mut changed = false;
            for i in 0..n {
                if locked[i].is_none() && body_lens[i] <= fair_share {
                    locked[i] = Some(body_lens[i]);
                    rem = rem.saturating_sub(body_lens[i]);
                    remaining -= 1;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let fallback_share = rem.checked_div(remaining).unwrap_or(0);
        let alloc = (0..n)
            .map(|i| locked[i].unwrap_or(fallback_share))
            .collect();
        return BatchBudgetPlan {
            alloc,
            reserved: vec![0; n],
        };
    }

    // Reservations active. Share the body budget in three tiers:
    //   1. visibility: every unreserved job keeps up to `BATCH_MIN_VISIBLE_BYTES` of its body;
    //   2. reservations: filled smallest-first, so a small reservation is honored in full
    //      before a larger one takes the rest (ties split evenly);
    //   3. leftover: water-filled across all jobs, lowest allocation first.
    // Under pressure each pool gets at least half, capped at its demand.
    // The visibility pool gets the odd byte when both pools need it.
    let vis_caps: Vec<usize> = (0..n)
        .map(|i| {
            if need[i] == 0 {
                body_lens[i].min(BATCH_MIN_VISIBLE_BYTES)
            } else {
                0
            }
        })
        .collect();
    let total_vis: usize = vis_caps.iter().copied().fold(0usize, usize::saturating_add);
    let vis_budget = total_vis.min(body_budget - total_need.min(body_budget / 2));
    let res_budget = total_need.min(body_budget - vis_budget);

    let mut alloc = vec![0usize; n];
    let vis_idx: Vec<usize> = (0..n).filter(|&i| vis_caps[i] > 0).collect();
    let vis_left = water_fill_budget(&mut alloc, &vis_caps, vis_idx, vis_budget);

    let mut order: Vec<usize> = (0..n).filter(|&i| need[i] > 0).collect();
    order.sort_by_key(|&i| (need[i], i));
    let mut res_rem = res_budget;
    let mut filled = 0;
    // Only commit a whole group. Funding part of a tie in input order could
    // otherwise leave the last job with nothing when the budget increases.
    for group in order.chunk_by(|&a, &b| need[a] == need[b]) {
        let amount = need[group[0]];
        if amount > res_rem / group.len() {
            break;
        }
        for &i in group {
            alloc[i] = amount;
        }
        res_rem -= amount * group.len();
        filled += group.len();
    }
    // Share the remainder across the first group that did not fit and all larger needs.
    let res_left = water_fill_budget(&mut alloc, &need, order[filled..].to_vec(), res_rem);

    let reserved: Vec<usize> = (0..n).map(|i| alloc[i].min(need[i])).collect();
    let leftover = body_budget - vis_budget - res_budget + vis_left + res_left;
    let all_idx: Vec<usize> = (0..n).collect();
    water_fill_budget(&mut alloc, body_lens, all_idx, leftover);

    BatchBudgetPlan { alloc, reserved }
}

/// Error-weighted variant: failed jobs are funded before passing jobs (passing jobs keep a
/// visibility floor first), falling back to plain fairness when reservations exist or no job failed.
fn allocate_batch_body_budgets_weighted(
    body_lens: &[usize],
    requests: &[usize],
    body_budget: usize,
    failed: &[bool],
) -> BatchBudgetPlan {
    let n = body_lens.len();
    let any_failed = failed.iter().any(|&f| f);
    let total_need: usize = body_lens
        .iter()
        .zip(requests.iter())
        .map(|(&len, &req)| req.min(len))
        .fold(0usize, usize::saturating_add);
    if !any_failed || total_need > 0 || n == 0 {
        return allocate_batch_body_budgets(body_lens, requests, body_budget);
    }
    let mut alloc = vec![0usize; n];
    // Visibility floor for passing jobs: up to 128 B each, at most a quarter of budget.
    let passing: Vec<usize> = (0..n).filter(|&i| !failed[i] && body_lens[i] > 0).collect();
    let floor_caps: Vec<usize> = body_lens
        .iter()
        .enumerate()
        .map(|(i, &len)| if failed[i] { 0 } else { len.min(128) })
        .collect();
    let floor_budget = floor_caps.iter().sum::<usize>().min(body_budget / 4);
    let floor_left = water_fill_budget(&mut alloc, &floor_caps, passing.clone(), floor_budget);
    // Fund failed jobs next (fair among themselves) with everything except the spent floor.
    let failed_idx: Vec<usize> = (0..n).filter(|&i| failed[i]).collect();
    let after_floor = body_budget.saturating_sub(floor_budget - floor_left);
    let fail_left = water_fill_budget(&mut alloc, body_lens, failed_idx, after_floor);
    // Leftover goes to passing jobs.
    water_fill_budget(&mut alloc, body_lens, passing, fail_left);
    BatchBudgetPlan {
        alloc,
        reserved: vec![0; n],
    }
}

/// Raises the lowest `alloc[i]` among `idx` first (max-min fairness), never past `caps[i]`,
/// until `rem` is spent or every job in `idx` is capped. Returns the unspent bytes.
fn water_fill_budget(alloc: &mut [usize], caps: &[usize], idx: Vec<usize>, mut rem: usize) -> usize {
    let mut active: Vec<usize> = idx.into_iter().filter(|&i| alloc[i] < caps[i]).collect();
    while rem > 0 && !active.is_empty() {
        let min_cur = active.iter().map(|&i| alloc[i]).min().unwrap_or(0);
        let band: Vec<usize> = active
            .iter()
            .copied()
            .filter(|&i| alloc[i] == min_cur)
            .collect();
        let band_cap = band.iter().map(|&i| caps[i]).min().unwrap_or(min_cur);
        let next_floor = active
            .iter()
            .filter(|&&i| alloc[i] > min_cur)
            .map(|&i| alloc[i])
            .min()
            .unwrap_or(usize::MAX);
        let target = band_cap.min(next_floor);
        let step = target - min_cur;

        // Check affordability before multiplying, even when rem == usize::MAX.
        if step <= rem / band.len() {
            for &i in &band {
                alloc[i] = target;
            }
            rem -= step * band.len();
        } else {
            let each = rem / band.len();
            let extra = rem % band.len();
            for (pos, &i) in band.iter().enumerate() {
                alloc[i] += each + usize::from(pos < extra);
            }
            rem = 0;
        }
        active.retain(|&i| alloc[i] < caps[i]);
    }
    rem
}

/// Formats `run_batch` output while enforcing an optional total byte budget across all jobs
/// with optional best-effort reservations via `BatchJob::reserve_output_bytes`.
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
    let codecs: Vec<OutputCodec> = jobs
        .iter()
        .map(|j| classify_command_codec(&j.cmd))
        .collect();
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

    for (idx, res) in batch.results.iter().enumerate() {
        let codec = codecs.get(idx).unwrap_or(&OutputCodec::Auto);
        match res {
            Ok(run) => {
                if run.used_external {
                    external_count += 1;
                } else {
                    builtin_count += 1;
                }
                let job_cmd = jobs.get(idx).map(|j| j.cmd.as_str()).unwrap_or("");
                let failed = crate::metrics::is_command_failure(job_cmd, run);
                if failed {
                    error_count += 1;
                }
                exit_failed_flags.push(failed);
                streams_list.push(StreamBody::from_run_for_codec(run, compact, codec));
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
        + footers.iter().map(|f| f.len()).sum::<usize>()
        + jobs.len().saturating_sub(1) * 2
        + batch_footer.len();

    // Intra-batch dedup (`[same as #k]`) for byte-identical successful jobs and identical
    // non-skipped validation errors: applied ONLY when `compact == true` or under batch overflow,
    // never altering fitting default (`compact == false`) output.
    let mut dup_of: Vec<Option<usize>> = vec![None; streams_list.len()];
    let use_batch_dedup = compact || (total_budget > 0 && raw_len > total_budget);
    if use_batch_dedup {
        for i in 0..streams_list.len() {
            if streams_list[i].combined_len() <= "[same as #1]\n".len() {
                continue;
            }
            match batch.results.get(i) {
                Some(Ok(_)) if !exit_failed_flags[i] => {
                    for j in 0..i {
                        if !exit_failed_flags[j]
                            && matches!(batch.results.get(j), Some(Ok(_)))
                            && streams_list[j].combined_len() == streams_list[i].combined_len()
                            && streams_list[j].stdout == streams_list[i].stdout
                            && streams_list[j].stderr == streams_list[i].stderr
                        {
                            let marker_len = format!("[same as #{}]\n", j + 1).len();
                            if streams_list[i].combined_len() > marker_len {
                                dup_of[i] = Some(j);
                            }
                            break;
                        }
                    }
                }
                Some(Err(err_i))
                    if !err_i.starts_with("skipped:")
                        && err_i != "cancelled"
                        && !err_i.starts_with("invalid batch (see #") =>
                {
                    for j in 0..i {
                        if matches!(batch.results.get(j), Some(Err(err_j)) if err_j == err_i) {
                            let marker_len = format!("[same as #{}]\n", j + 1).len();
                            if streams_list[i].combined_len() > marker_len {
                                dup_of[i] = Some(j);
                            }
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }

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
        // Same bytes as `assemble_with` over rendered bodies, without per-job body copies
        // (combined bodies always end with `\n` when non-empty).
        let full_uncollapsed_len = headers.iter().map(|h| h.len()).sum::<usize>()
            + body_lens.iter().sum::<usize>()
            + footers.iter().map(|f| f.len()).sum::<usize>()
            + jobs.len().saturating_sub(1) * 2
            + batch_footer.len();
        let mut text = String::with_capacity(raw_len);
        for i in 0..jobs.len() {
            if i > 0 {
                text.push_str("\n\n");
            }
            text.push_str(&headers[i]);
            let body_start = text.len();
            if compact {
                if let Some(k) = dup_of.get(i).copied().flatten() {
                    text.push_str(&format!("[same as #{}]\n", k + 1));
                } else {
                    streams_list[i].push_combined_into(&mut text);
                }
            } else {
                streams_list[i].push_combined_into(&mut text);
            }
            // Close a fence the job left open so it cannot swallow its footer or later jobs.
            let closed = match close_unclosed_fence_str(&text[body_start..]) {
                Cow::Owned(closed) => Some(closed),
                Cow::Borrowed(_) => None,
            };
            if let Some(closed) = closed {
                text.truncate(body_start);
                text.push_str(&closed);
                text.push('\n');
            }
            text.push_str(&footers[i]);
        }
        text.push_str(&batch_footer);
        if total_budget == 0 || text.len() <= total_budget {
            let len = text.len();
            return FormattedOutput {
                text,
                raw_bytes: full_uncollapsed_len.max(len),
                sent_bytes: len,
                spilled: false,
            };
        }
    }

    // Record the exact 0-based line offset of each job body, then stream the raw output straight
    // into the spill file (no full-batch render copy). `raw_full_bytes` is exact: `body_lens`
    // are the byte lengths `write_combined_to` emits.
    let mut job_line_offsets = Vec::with_capacity(jobs.len());
    let mut cur_lines = 0usize;
    for i in 0..jobs.len() {
        if i > 0 {
            cur_lines += 2;
        }
        cur_lines += headers[i].bytes().filter(|&c| c == b'\n').count();
        job_line_offsets.push(cur_lines);
        cur_lines += streams_list[i].combined_line_count();
        cur_lines += footers[i].bytes().filter(|&c| c == b'\n').count();
    }
    let raw_full_bytes = headers.iter().map(|h| h.len()).sum::<usize>()
        + body_lens.iter().sum::<usize>()
        + footers.iter().map(|f| f.len()).sum::<usize>()
        + jobs.len().saturating_sub(1) * 2
        + batch_footer.len();
    let spill_res = save_overflow_file_registered_with_writer(|w| {
        for i in 0..jobs.len() {
            if i > 0 {
                w.write_all(b"\n\n")?;
            }
            w.write_all(headers[i].as_bytes())?;
            streams_list[i].write_combined_to(&mut *w)?;
            w.write_all(footers[i].as_bytes())?;
        }
        w.write_all(batch_footer.as_bytes())
    });
    let (spill_meta, footer_hint) = match &spill_res {
        Ok((p, Some(id), bytes, lines)) => {
            let s = p.display().to_string();
            let footer =
                crate::ledger::format_batch_spill_footer(total_budget, raw_len, *lines, *id, &s);
            (Some((s, Some(*id), *bytes, *lines)), footer)
        }
        Ok((p, None, bytes, lines)) => {
            let s = p.display().to_string();
            let footer = format!(
                "[batch output capped at {total_budget}B from {raw_len}B, {lines} lines · file: {s}]"
            );
            (Some((s, None, *bytes, *lines)), footer)
        }
        Err(e) => (
            None,
            format!("[batch output capped at {total_budget}B from {raw_len}B — failed to save batch: {e}]"),
        ),
    };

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

    let requests: Vec<usize> = jobs
        .iter()
        .map(|j| j.reserve_output_bytes.unwrap_or(0))
        .collect();
    let effective_body_lens: Vec<usize> = (0..jobs.len())
        .map(|i| match dup_of.get(i).copied().flatten() {
            Some(k) => format!("[same as #{}]\n", k + 1).len(),
            None => body_lens[i],
        })
        .collect();
    let mut plan = allocate_batch_body_budgets_weighted(
        &effective_body_lens,
        &requests,
        body_budget,
        &exit_failed_flags,
    );
    let has_reservations = plan.reserved.iter().any(|&r| r > 0);
    let hint = match &spill_meta {
        Some((p, id, bytes, lines)) => JumpHint::SpillFile {
            path: p.clone(),
            is_batch: true,
            handle: *id,
            bytes: *bytes,
            lines: *lines,
        },
        None => JumpHint::None,
    };
    let render_open_body = |i: usize, share: usize| {
        if let Some(k) = dup_of.get(i).copied().flatten() {
            let marker = format!("[same as #{}]", k + 1);
            if share >= marker.len() {
                return format!("{marker}\n");
            }
            return String::new();
        }
        let s = &streams_list[i];
        let codec = codecs.get(i).unwrap_or(&OutputCodec::Auto);
        if body_lens[i] <= share {
            s.render_combined()
        } else if share == 0 {
            String::new()
        } else if let Some(src) = src_refs[i] {
            render_source_ref(src, &s.render_combined(), share)
        } else if has_reservations
            && exit_failed_flags[i]
            && codec.is_exact()
            && share < MIN_SPLIT_STREAM_BYTES
            && !s.stderr.trim().is_empty()
        {
            // Below the normal split threshold an exact read would show stdout alone.
            // Keep the error first in the budget, even if the stream marker cannot fit.
            let err = s.stderr.trim_end_matches(['\r', '\n']);
            if s.stdout.is_empty() || err.len() + "\n[stderr]\n".len() >= share {
                return fit_head_utf8_fence_safe(err, share);
            }
            BudgetFrame {
                header: "",
                body: &s.stdout,
                footer: &format!("\n[stderr]\n{err}"),
            }
            .render(share, CutMode::Head)
        } else {
            digest_local_output_with_codec(
                s,
                codec,
                exit_failed_flags[i],
                share,
                job_line_offsets[i],
                &hint,
            )
        }
    };

    let render_body = |i: usize, share: usize| close_unclosed_fence(render_open_body(i, share));

    // A tiny request can replace a larger default preview. Defer these bodies so
    // bytes left unused by line/UTF-8 truncation can top them up without taking
    // another job's grant or rendering a body twice.
    let mut deferred = Vec::new();
    let mut spare = 0;
    let mut capped_bodies = Vec::with_capacity(jobs.len());
    for (i, &share) in plan.alloc.iter().enumerate() {
        if requests[i] > 0
            && requests[i] <= share
            && share < effective_body_lens[i].min(BATCH_MIN_VISIBLE_BYTES)
        {
            deferred.push(i);
            capped_bodies.push(String::new());
        } else {
            let body = render_body(i, share);
            spare += share.saturating_sub(body.len());
            capped_bodies.push(body);
        }
    }
    if !deferred.is_empty() {
        if spare > 0 {
            let caps: Vec<_> = effective_body_lens
                .iter()
                .map(|&len| len.min(BATCH_MIN_VISIBLE_BYTES))
                .collect();
            water_fill_budget(&mut plan.alloc, &caps, deferred.clone(), spare);
        }
        for i in deferred {
            capped_bodies[i] = render_body(i, plan.alloc[i]);
        }
    }

    let assembled = assemble_with(&headers, &capped_bodies, Some(&footer_hint));
    if assembled.len() <= total_budget && scan_unclosed_fence(&assembled).is_none() {
        let sent_bytes = assembled.len();
        return FormattedOutput {
            text: assembled,
            raw_bytes: raw_full_bytes,
            sent_bytes,
            spilled: true,
        };
    }

    // Tight budget fallback 1: if reservations are active, trim only non-reserved headroom first
    // so reserved jobs stay intact before falling back to uniform compaction.
    if has_reservations {
        let mut excess = assembled.len().saturating_sub(total_budget);
        let mut trimmed = capped_bodies.clone();
        let mut trim_order: Vec<usize> = (0..trimmed.len())
            .filter(|&i| trimmed[i].len() > plan.reserved[i])
            .collect();
        trim_order.sort_by(|&a, &b| {
            let ha = trimmed[a].len().saturating_sub(plan.reserved[a]);
            let hb = trimmed[b].len().saturating_sub(plan.reserved[b]);
            hb.cmp(&ha).then_with(|| a.cmp(&b))
        });
        for i in trim_order {
            if excess == 0 {
                break;
            }
            let headroom = trimmed[i].len().saturating_sub(plan.reserved[i]);
            if headroom == 0 {
                continue;
            }
            let cut = headroom.min(excess);
            let target = trimmed[i].len().saturating_sub(cut);
            let before_len = trimmed[i].len();
            trimmed[i] = if target == 0 {
                String::new()
            } else {
                truncate_head_tail_strict(&trimmed[i], target, "")
            };
            excess = excess.saturating_sub(before_len.saturating_sub(trimmed[i].len()));
        }
        let retry_reserved = assemble_with(&headers, &trimmed, Some(&footer_hint));
        if retry_reserved.len() <= total_budget && scan_unclosed_fence(&retry_reserved).is_none() {
            let sent_bytes = retry_reserved.len();
            return FormattedOutput {
                text: retry_reserved,
                raw_bytes: raw_full_bytes,
                sent_bytes,
                spilled: true,
            };
        }
    }

    // Tight budget fallback 2: preserve reserved and short verbatim jobs, shrink oversized bodies
    let compacted_bodies: Vec<String> = capped_bodies
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let shrunk = if (plan.reserved[i] > 0 && b.len() <= plan.reserved[i])
                || (effective_body_lens[i] <= plan.alloc[i] && b.len() <= BATCH_MIN_VISIBLE_BYTES)
            {
                b.clone()
            } else if exit_failed_flags[i] && b.len() > 512 {
                truncate_head_tail_strict(b, 512, "")
            } else if b.len() > 128 {
                truncate_head_tail_strict(b, 128, "")
            } else {
                b.clone()
            };
            close_unclosed_fence_str(&shrunk).into_owned()
        })
        .collect();
    let retry = assemble_with(&headers, &compacted_bodies, Some(&footer_hint));
    if retry.len() <= total_budget && scan_unclosed_fence(&retry).is_none() {
        let sent_bytes = retry.len();
        return FormattedOutput {
            text: retry,
            raw_bytes: raw_full_bytes,
            sent_bytes,
            spilled: true,
        };
    }
    let spill_note = match &spill_meta {
        Some((p, Some(id), bytes, lines)) => {
            let end = 200usize.min((*lines).max(1));
            format!(
                "spilled {bytes}B, {lines} lines → @{id} · next: slice @{id}:1-{end} · grep: rg -n PAT @{id} · file: {p}"
            )
        }
        Some((p, None, bytes, lines)) => {
            format!("spilled {bytes}B, {lines} lines · file: {p}")
        }
        None => footer_hint.clone(),
    };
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
    fn strip_ansi_removes_colors_and_osc() {
        let raw = "\x1b[31merror\x1b[0m: plain \x1b]0;title\x07text\n";
        assert_eq!(strip_ansi(raw), "error: plain text\n");
    }

    #[test]
    fn zero_copy_stream_body_matches_rendered_bytes_and_streams_spill() {
        // Plain text borrows; ANSI text is stripped into an owned copy.
        assert!(matches!(strip_ansi_cow("plain text"), Cow::Borrowed("plain text")));
        assert!(matches!(strip_ansi_cow("\x1b[31mred\x1b[0m"), Cow::Owned(ref s) if s == "red"));
        assert_eq!(cap_mcp_output("\x1b[1mbold\x1b[0m".to_string(), 0), "bold");

        let mut out = mk_run("line one\nno trailing newline");
        out.stderr = "\x1b[33mwarn\x1b[0m".to_string();
        let streams = StreamBody::from_run_for_codec(&out, false, &OutputCodec::Auto);
        assert!(matches!(streams.stdout, Cow::Borrowed(_)), "plain stdout must borrow");
        assert!(matches!(streams.stderr, Cow::Owned(_)), "ANSI stderr must be stripped");

        let rendered = streams.render_combined();
        assert_eq!(rendered, "line one\nno trailing newline\n[stderr]\nwarn\n");
        assert_eq!(rendered.len(), streams.combined_len());
        let mut written = Vec::new();
        let lines = streams.write_combined_to(&mut written).unwrap();
        assert_eq!(written, rendered.as_bytes());
        assert_eq!(lines, rendered.matches('\n').count());
        assert_eq!(streams.combined_line_count(), lines);
        let mut pushed = String::new();
        assert_eq!(streams.push_combined_into(&mut pushed), lines);
        assert_eq!(pushed, rendered);

        let path = save_overflow_file_with_writer(|w| {
            streams.write_combined_to(w)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), rendered);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn single_stream_buildlog_preserve_warnings_keeps_warnings_inline() {
        let codec = OutputCodec::BuildLog {
            preserve_warnings: true,
        };
        let mut stderr = String::from("error[E0308]: mismatched types\n  --> src/lib.rs:1:1\n");
        for i in 0..120 {
            if i == 17 {
                stderr.push_str("warning: SENTINEL_WARN_17 unused variable\n");
            } else {
                stderr.push_str(&format!("warning: unused variable `v{i}` padding text\n"));
            }
            stderr.push_str(&format!("  --> src/lib.rs:{}:5\n", i + 2));
        }
        assert!(stderr.len() > 3000, "stderr {} bytes", stderr.len());
        let mut out = mk_run("");
        out.stderr = stderr;
        let streams = StreamBody::from_run_for_codec(&out, false, &codec);
        assert!(!streams.has_both_streams());
        let rendered =
            digest_local_output_with_codec(&streams, &codec, false, 3000, 0, &JumpHint::None);
        assert!(
            rendered.contains("SENTINEL_WARN_17"),
            "preserved warning dropped:\n{rendered}"
        );
        assert!(
            !rendered.contains("warning(s) folded"),
            "warnings folded despite preserve_warnings:\n{rendered}"
        );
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
            BatchJob { id: None, cmd: "short_one".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
            BatchJob { id: None, cmd: "huge_one".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
            BatchJob { id: None, cmd: "short_two".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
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
        assert!(out.contains("file: "));
        assert!(out.contains("→ @"));

        // Clean up spill file
        if let Some(start) = out.find("file: ") {
            let rest = &out[start + "file: ".len()..];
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
                reserve_output_bytes: None,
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
            reserve_output_bytes: None,
        });
        results.push(Ok(mk_run(&build_log)));

        // Job 14 (idx 13): huge local Markdown doc
        let mut local_md = String::from("# Local Spec\n\nIntro summary line.\n\n");
        for i in 0..36 {
            local_md.push_str(&format!("## Section {i:02}\nBody paragraph {i} describing config options and benchmarks in detail.\nLine extra A{i}.\nLine extra B{i}.\n\n"));
        }
        jobs.push(BatchJob {
            id: Some("md".into()),
            cmd: "render-spec spec.md".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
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
            reserve_output_bytes: None,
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
            reserve_output_bytes: None,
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
            reserve_output_bytes: None,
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
        let marker = "file: ";
        let s_pos = rendered.rfind(marker).expect("missing batch spill marker") + marker.len();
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
                reserve_output_bytes: None,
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
                reserve_output_bytes: None,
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
            reserve_output_bytes: None,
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
            formatted.contains("file: ") && formatted.contains("→ @"),
            "spill path dropped on short stdout + huge stderr:\n{formatted}"
        );
        assert!(
            formatted.contains("FatalError: connection reset"),
            "stderr error dropped:\n{formatted}"
        );

        if let Some(start) = formatted.rfind("file: ") {
            let rest = &formatted[start + "file: ".len()..];
            let end = rest.find([']', '\n']).unwrap_or(rest.len());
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

    fn cleanup_test_spill(text: &str) {
        for marker in ["full output saved to: ", "full batch saved to: "] {
            let mut search = text;
            while let Some(pos) = search.find(marker) {
                let rest = &search[pos + marker.len()..];
                let end = rest.find([']', '\n']).unwrap_or(rest.len());
                let raw = rest[..end].trim();
                let path_part = raw.split(" — ").next().unwrap_or(raw).trim();
                let _ = std::fs::remove_file(path_part);
                search = &rest[end..];
            }
        }
    }

    fn make_multiline_rustc_warnings(count: usize) -> String {
        let mut s = String::new();
        for i in 1..=count {
            s.push_str(&format!(
                "warning: unused variable: `tmp_{i:03}`\n \
                 --> src/mod_{i:03}.rs:{i}:9\n  \
                  |\n\
                {i} |     let tmp_{i:03} = compute_value({i});\n  \
                  |         ^^^^^^^ help: if this is intentional, prefix it with an underscore: `_tmp_{i:03}`\n  \
                  |\n  \
                  = note: `#[warn(unused_variables)]` on by default\n\n"
            ));
        }
        s
    }

    #[test]
    fn host_default_run_mtu_negotiates_conservative_8800_vs_16384_large_hosts() {
        assert_eq!(host_default_run_mtu("antigravity"), 8_800);
        assert_eq!(host_default_run_mtu("other"), 8_800);
        assert_eq!(host_default_run_mtu(""), 8_800);
        assert_eq!(host_default_run_mtu("windsurf"), 8_800);
        assert_eq!(host_default_run_mtu("claude-code"), 16_384);
        assert_eq!(host_default_run_mtu("claude-desktop"), 16_384);
        assert_eq!(host_default_run_mtu("codex"), 16_384);
        assert_eq!(host_default_run_mtu("cursor"), 16_384);
    }

    #[test]
    fn classify_command_codec_uses_final_pipeline_stage_and_warning_flags() {
        assert_eq!(classify_command_codec("slice a.rs:1-80 b.rs:20-90"), OutputCodec::Slice);
        assert_eq!(classify_command_codec("cd src && slice a.rs:1-50 2>&1"), OutputCodec::Slice);
        assert_eq!(classify_command_codec("slice a.rs:1-300 | rg -n warning:"), OutputCodec::Search);
        assert_eq!(classify_command_codec("cargo test 2>&1 | rg FAILED"), OutputCodec::Search);
        assert_eq!(
            classify_command_codec("rg -n foo src/ | head -n 50"),
            OutputCodec::ExactRead {
                kind: ExactReadKind::Lines,
                single_file: None,
            }
        );
        assert_eq!(
            classify_command_codec("git -C repo diff HEAD~1"),
            OutputCodec::ExactRead {
                kind: ExactReadKind::Diff,
                single_file: None,
            }
        );
        assert_eq!(classify_command_codec("git grep warning"), OutputCodec::Search);
        assert_eq!(
            classify_command_codec("cat src/main.rs"),
            OutputCodec::ExactRead {
                kind: ExactReadKind::Cat,
                single_file: Some("src/main.rs".into()),
            }
        );
        assert_eq!(
            classify_command_codec("outline --match 'fn ' src/"),
            OutputCodec::ExactRead {
                kind: ExactReadKind::Lines,
                single_file: None,
            }
        );
        assert_eq!(
            classify_command_codec("fd -t f src/"),
            OutputCodec::ExactRead {
                kind: ExactReadKind::Lines,
                single_file: None,
            }
        );
        assert_eq!(
            classify_command_codec("cargo test --locked"),
            OutputCodec::BuildLog {
                preserve_warnings: false,
            }
        );
        assert_eq!(
            classify_command_codec("cargo clippy --all-targets"),
            OutputCodec::BuildLog {
                preserve_warnings: true,
            }
        );
        assert_eq!(
            classify_command_codec("RUSTFLAGS=\"-D warnings\" cargo check"),
            OutputCodec::BuildLog {
                preserve_warnings: true,
            }
        );
        assert_eq!(classify_command_codec("cargo metadata --format-version 1"), OutputCodec::Auto);
        assert_eq!(
            classify_command_codec("timeout 30 env CI=1 pytest tests/"),
            OutputCodec::BuildLog {
                preserve_warnings: false,
            }
        );
        assert_eq!(
            classify_command_codec("eslint --max-warnings=0 src/"),
            OutputCodec::BuildLog {
                preserve_warnings: true,
            }
        );
    }

    #[test]
    fn slice_20kb_overflow_is_lossless_with_multi_target_continuation_cursor() {
        // 1. Single-target 20 KB slice with both compact=false and compact=true
        let mut body = String::from("==> src/matcher.rs:1-400 (of 500) <==\n");
        for i in 1..=400 {
            body.push_str(&format!(
                "{i}:     let line_{i:03} = \"error: warning: test payload padding for lossless slice check\";\n"
            ));
        }
        assert!(body.len() > 20_000, "fixture too small: {}", body.len());
        let run = mk_run(&body);

        for compact in [false, true] {
            let out = format_capped_run_for_cmd(
                &run,
                "slice src/matcher.rs:1-400",
                DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
                compact,
            );
            cleanup_test_spill(&out);
            assert!(
                out.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
                "compact={compact} exceeded 8800B: {}",
                out.len()
            );
            assert!(!out.contains("middle anchors"), "middle-folded slice:\n{out}");
            assert!(!out.contains("middle diagnostics"), "diag-folded slice:\n{out}");
            assert!(!out.contains("[build/test log"), "misclassified slice:\n{out}");
            assert!(out.contains("==> src/matcher.rs:1-400 (of 500) <=="));
            assert!(out.contains("1:     let line_001 ="));
            assert!(out.contains("file: ") && out.contains("→ @"), "missing spill path:\n{out}");

            // Verify contiguous lines 1..=last with zero gaps and exact cursor `next = last + 1`
            let mut last_seen = 0usize;
            for line in out.lines() {
                if let Some((num_s, _)) = line.split_once(": ") {
                    if let Ok(n) = num_s.parse::<usize>() {
                        assert_eq!(n, last_seen + 1, "gap or reorder in slice output at {n}:\n{out}");
                        last_seen = n;
                    }
                }
            }
            assert!(last_seen > 50, "expected >50 contiguous lines, got {last_seen}");
            let expected_cursor = format!(
                "[truncated at L{last_seen}/400 — continue: slice src/matcher.rs:{}-400]",
                last_seen + 1
            );
            assert!(
                out.contains(&expected_cursor),
                "expected cursor `{expected_cursor}` in:\n{out}"
            );
        }

        // 2. Multi-target slice overflowing mid-first-target preserves ALL remaining targets
        let mut multi = String::from("==> src/a.rs:1-200 (of 300) <==\n");
        for i in 1..=200 {
            multi.push_str(&format!("{i}: fn alpha_{i:03}() {{ let x = \"padding_payload_text_here\"; }}\n"));
        }
        multi.push_str("\n==> my dir/b.rs:10-90 (of 120) <==\n");
        for i in 10..=90 {
            multi.push_str(&format!("{i}: fn beta_{i:03}() {{}}\n"));
        }
        let multi_run = mk_run(&multi);
        let multi_out = format_capped_run_for_cmd(
            &multi_run,
            "slice src/a.rs:1-200 'my dir/b.rs:10-90'",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&multi_out);
        assert!(multi_out.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(
            multi_out.contains("continue: slice src/a.rs:")
                && multi_out.contains("'my dir/b.rs:10-90'"),
            "multi-target cursor lost second target:\n{multi_out}"
        );

        // 3. Multi-target cut right at boundary trims orphan second header cleanly
        let mut boundary = String::from("==> src/first.rs:1-12 (of 12) <==\n");
        for i in 1..=12 {
            boundary.push_str(&format!("{i}: let a = \"{}\";\n", "x".repeat(48)));
        }
        boundary.push_str("\n==> src/second.rs:10-200 (of 200) <==\n");
        for i in 10..=200 {
            boundary.push_str(&format!("{i}: let b = \"{}\";\n", "y".repeat(48)));
        }
        let b_run = mk_run(&boundary);
        // Tight budget big enough for all of first.rs (~750B) + cursors + spill handle footer, not body of second.rs
        let b_out = format_capped_run_for_cmd(&b_run, "slice src/first.rs:1-12 src/second.rs:10-200", 1_080, false);
        cleanup_test_spill(&b_out);
        assert!(b_out.len() <= 1_080, "got {}", b_out.len());
        assert!(
            b_out.contains("12: let a ="),
            "first target lost:\n{b_out}"
        );
        assert!(
            !b_out.contains("==> src/second.rs:10-200"),
            "orphan second header should be trimmed:\n{b_out}"
        );
        assert!(
            b_out.contains("continue: slice src/second.rs:10-200"),
            "expected clean second-target continuation:\n{b_out}"
        );
    }

    #[test]
    fn search_tail_counts_only_hidden_matches_and_resumes_after_head() {
        let text = format!(
            "first.rs:1:α\r\n{}last.rs:92:終",
            "middle.rs:2:match\n".repeat(90)
        );
        let hint = JumpHint::SpillFile {
            path: "out.txt".into(),
            is_batch: false,
            handle: Some(7),
            bytes: text.len(),
            lines: 92,
        };
        let out = format_search_overflow(&text, 520, &hint);
        assert!(out.len() <= 520);
        assert!(out.starts_with("first.rs:1:α\r\n"));
        assert!(out.contains("last.rs:92:終\n[spilled"), "{out}");
        let head = out.lines().take_while(|l| !l.starts_with("...")).count();
        let hidden = 90 - out.matches("middle.rs:2:match\n").count();
        assert!(out.contains(&format!("+{hidden} more match(es) across 1 file(s)")), "{out}");
        assert!(out.contains(&format!("middle.rs ({hidden})")));
        assert!(out.contains(&format!("next: slice @7:{}-92", head + 1)), "{out}");
    }

    #[test]
    fn batch_search_keeps_the_last_match_and_short_sibling() {
        let jobs = ["grep -n needle file", "echo control"].map(|cmd| BatchJob {
            id: None,
            cmd: cmd.into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
        });
        let matches: String = (1..=200).map(|i| format!("{i}:needle {i}\r\n")).collect();
        let batch = BatchOutput {
            results: vec![Ok(mk_run(&matches)), Ok(mk_run("control output\n"))],
            total_elapsed_ms: 10,
        };
        let out = format_budgeted_batch(&batch, &jobs, 1024, false);
        cleanup_test_spill(&out);
        assert!(out.len() <= 1024);
        assert!(out.contains("1:needle 1\r\n"));
        assert!(out.contains("200:needle 200"), "{out}");
        assert!(out.contains("control output"));
    }

    #[test]
    fn search_tail_respects_tight_caps_fences_and_oversized_lines() {
        let text = format!("1:🍎\r\n{}~~~\n99:終\r\n", "2:résultat\n".repeat(97));
        for cap in 1..=512 {
            let out = format_search_overflow(&text, cap, &JumpHint::None);
            assert!(out.len() <= cap, "{cap}: {out}");
            assert!(scan_unclosed_fence(&out).is_none(), "{cap}: {out}");
        }
        let out = format_search_overflow(&text, 360, &JumpHint::None);
        assert!(out.starts_with("1:🍎\r\n") && out.contains("99:終"));
        let long = format!("start\n{}\n", "巨".repeat(600));
        let out = format_search_overflow(&long, 200, &JumpHint::None);
        assert!(out.starts_with("start\n") && !out.contains('巨'), "{out}");
        assert_eq!(format_search_overflow(&text, 0, &JumpHint::None), text);
        assert_eq!(format_search_overflow(&text, text.len(), &JumpHint::None), text);
    }

    #[test]
    fn rg_with_warning_and_error_lines_and_outline_never_trigger_build_log() {
        let mut rg_out = String::new();
        let files = [
            ("src/alpha.rs", 80),
            ("src/beta.rs", 120),
            ("src/gamma.rs", 65),
            ("src/delta.rs", 40),
        ];
        for (f, n) in files {
            for i in 1..=n {
                rg_out.push_str(&format!(
                    "{f}:{i}:    // warning: deprecated error: FAILED check item {i} padding payload\n"
                ));
            }
        }
        assert!(rg_out.len() > 22_000);
        let run = mk_run(&rg_out);
        let formatted = format_capped_run_for_cmd(
            &run,
            "rg -n \"warning:|error:\" src/",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&formatted);
        assert!(formatted.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(!formatted.contains("[build/test log"), "rg misclassified as BuildLog:\n{formatted}");
        assert!(!formatted.contains("middle diagnostics"), "rg middle-folded:\n{formatted}");
        assert!(!formatted.contains("middle anchors"), "rg middle-folded:\n{formatted}");
        assert!(formatted.contains("src/alpha.rs:1:"));
        assert!(formatted.contains("src/delta.rs:40:"));
        assert!(
            formatted.contains("more match(es) across") && formatted.contains("src/beta.rs ("),
            "expected remaining-file histogram:\n{formatted}"
        );

        // Single-file `rg -n` (line numbers only, no file prefix) falls back cleanly to line count
        let single_rg: String = (1..=400)
            .map(|i| format!("{i}: warning: matched line number {i} with padding content here\n"))
            .collect();
        let single_fmt = format_capped_run_for_cmd(
            &mk_run(&single_rg),
            "rg -n warning src/alpha.rs",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&single_fmt);
        assert!(single_fmt.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(!single_fmt.contains("[build/test log"));
        assert!(single_fmt.contains("1: warning: matched line number 1"));
        assert!(single_fmt.contains("400: warning: matched line number 400"));
        assert!(single_fmt.contains("truncated at line"), "{single_fmt}");

        // `outline` containing `Error` / `Failure` symbols never triggers middle diagnostics
        let outline_out: String = (1..=350)
            .map(|i| format!("src/mod.rs:{i}: pub fn handle_error_{i:03}() -> Result<(), Error>\n"))
            .collect();
        let outline_fmt = format_capped_run_for_cmd(
            &mk_run(&outline_out),
            "outline src/mod.rs",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&outline_fmt);
        assert!(outline_fmt.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(!outline_fmt.contains("middle diagnostics"), "{outline_fmt}");
        assert!(!outline_fmt.contains("[build/test log"), "{outline_fmt}");
        assert!(outline_fmt.contains("src/mod.rs:1: pub fn handle_error_001"));
    }

    #[test]
    fn failing_cargo_test_with_90_warnings_surfaces_failed_panic_and_respects_clippy_and_d_warnings() {
        let warnings_90 = make_multiline_rustc_warnings(90);
        assert!(warnings_90.len() > 20_000, "fixture too small: {}", warnings_90.len());

        let failed_stdout = "\
running 12 tests
test parser::ok_1 ... ok
test parser::ok_2 ... ok
test parser::rejects_bad_escape ... FAILED

failures:

---- parser::rejects_bad_escape stdout ----

thread 'parser::rejects_bad_escape' panicked at src/parser.rs:142:9:
custom panic reason: unexpected escaped quote
assertion `left == right` failed
  left: \"escaped_bad\"
 right: \"escaped_ok\"
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    parser::rejects_bad_escape

test result: FAILED. 11 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
";

        // 1. Two-stream `cargo test` (90 warnings + `error: test failed` on stderr, FAILED panic on stdout)
        let mut two_stream = mk_run(failed_stdout);
        two_stream.stderr = format!("{warnings_90}error: test failed, to rerun pass `--lib`\n");
        two_stream.exit_code = 101;
        two_stream.used_builtin = false;
        two_stream.used_external = true;

        let out_two = format_capped_run_for_cmd(
            &two_stream,
            "cargo test --locked",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&out_two);
        assert!(out_two.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES, "got {}B", out_two.len());
        assert!(out_two.contains("parser::rejects_bad_escape"), "{out_two}");
        assert!(out_two.contains("custom panic reason: unexpected escaped quote"), "{out_two}");
        assert!(out_two.contains("left: \"escaped_bad\""), "{out_two}");
        assert!(out_two.contains("right: \"escaped_ok\""), "{out_two}");
        assert!(out_two.contains("warning(s) folded"), "expected folded warning counter:\n{out_two}");
        assert!(
            !out_two.contains("#[warn(unused_variables)]"),
            "rustc warning body leaked into failing cargo test output:\n{out_two}"
        );

        // 2. Single combined stream (`cargo test 2>&1`) with 90 multi-line warnings + FAILED panic
        let mut merged = mk_run(&format!("{warnings_90}{failed_stdout}"));
        merged.exit_code = 101;
        merged.used_builtin = false;
        merged.used_external = true;

        let out_merged = format_capped_run_for_cmd(
            &merged,
            "cargo test 2>&1",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&out_merged);
        assert!(out_merged.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES, "got {}B", out_merged.len());
        assert!(out_merged.contains("thread 'parser::rejects_bad_escape' panicked at"), "{out_merged}");
        assert!(out_merged.contains("custom panic reason: unexpected escaped quote"), "{out_merged}");
        assert!(out_merged.contains("left: \"escaped_bad\""), "{out_merged}");
        assert!(out_merged.contains("90 warning(s) folded"), "{out_merged}");
        assert!(
            !out_merged.contains("#[warn(unused_variables)]"),
            "warning continuation leaked:\n{out_merged}"
        );

        // 3. `cargo clippy` (exit 0, 90 warnings): MUST preserve warnings inline
        let mut clippy_run = mk_run("");
        clippy_run.stderr = warnings_90.clone();
        clippy_run.exit_code = 0;
        let out_clippy = format_capped_run_for_cmd(
            &clippy_run,
            "cargo clippy --all-targets",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&out_clippy);
        assert!(out_clippy.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(out_clippy.contains("warning: unused variable: `tmp_001`"), "{out_clippy}");
        assert!(out_clippy.contains("#[warn(unused_variables)]"), "{out_clippy}");
        assert!(!out_clippy.contains("warning(s) folded"), "{out_clippy}");

        // 4. Anti-collapse guard: exit != 0 with 0 error blocks and ONLY warnings (e.g. -D warnings / --max-warnings=0)
        let mut warn_only_fail = mk_run("");
        warn_only_fail.stderr = warnings_90.clone();
        warn_only_fail.exit_code = 1;
        let out_wfail = format_capped_run_for_cmd(
            &warn_only_fail,
            "cargo check",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&out_wfail);
        assert!(out_wfail.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(
            out_wfail.contains("warning: unused variable: `tmp_001`"),
            "exit!=0 with 0 errors must never hide warnings:\n{out_wfail}"
        );
        assert!(!out_wfail.contains("warning(s) folded"), "{out_wfail}");

        // 5. Passing `cargo test` (exit 0) with 90 stderr warnings + passing stdout folds warnings cleanly
        let mut pass_run = mk_run("running 12 tests\ntest result: ok. 12 passed; 0 failed; 0 ignored\n");
        pass_run.stderr = warnings_90;
        pass_run.exit_code = 0;
        let out_pass = format_capped_run_for_cmd(
            &pass_run,
            "cargo test",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&out_pass);
        assert!(out_pass.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(out_pass.contains("test result: ok. 12 passed; 0 failed"), "{out_pass}");
        assert!(out_pass.contains("warning(s) on stderr folded"), "{out_pass}");
    }

    #[test]
    fn mixed_run_batch_applies_exact_codec_to_slice_and_log_codec_to_cargo_test() {
        let mut slice_body = String::from("==> src/core.rs:1-300 (of 400) <==\n");
        for i in 1..=300 {
            slice_body.push_str(&format!("{i}: pub fn item_{i:03}() {{ /* padding line content */ }}\n"));
        }
        let mut cargo_run = mk_run(
            "running 5 tests\ntest core::boom ... FAILED\n\nfailures:\n---- core::boom stdout ----\nthread 'core::boom' panicked at src/core.rs:99:5:\nassertion failed: expected 42\n\ntest result: FAILED. 4 passed; 1 failed\n",
        );
        cargo_run.stderr = format!(
            "{}error: test failed, to rerun pass `--lib`\n",
            make_multiline_rustc_warnings(60)
        );
        cargo_run.exit_code = 101;
        cargo_run.used_builtin = false;
        cargo_run.used_external = true;

        let jobs = vec![
            BatchJob {
                id: Some("code".into()),
                cmd: "slice src/core.rs:1-300".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
            BatchJob {
                id: Some("test".into()),
                cmd: "cargo test".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
        ];
        let batch = BatchOutput {
            results: vec![Ok(mk_run(&slice_body)), Ok(cargo_run)],
            total_elapsed_ms: 95,
        };

        for compact in [false, true] {
            let rendered = format_budgeted_batch(&batch, &jobs, DEFAULT_BATCH_MAX_OUTPUT_BYTES, compact);
            cleanup_test_spill(&rendered);
            assert!(
                rendered.len() <= DEFAULT_BATCH_MAX_OUTPUT_BYTES,
                "compact={compact} exceeded 8800B: {}",
                rendered.len()
            );
            assert!(!rendered.contains("middle anchors"), "{rendered}");
            assert!(!rendered.contains("middle diagnostics"), "{rendered}");
            assert!(
                rendered.contains("continue: slice src/core.rs:"),
                "slice job missing continuation cursor:\n{rendered}"
            );
            assert!(
                rendered.contains("assertion failed: expected 42"),
                "cargo test job lost FAILED panic:\n{rendered}"
            );
            assert!(
                rendered.contains("warning(s) folded"),
                "cargo test job did not fold warnings:\n{rendered}"
            );
        }
    }

    #[test]
    fn allocate_batch_body_budgets_handles_default_reserved_overflow_and_oversubscribed_issue109() {
        // 1. Default (no reservations): matches classic water-filling.
        let def = allocate_batch_body_budgets(&[100, 3000, 200], &[0, 0, 0], 1000);
        assert_eq!(def.alloc, vec![100, 700, 200]);
        assert_eq!(def.reserved, vec![0, 0, 0]);

        // 2. Single reservation where actual output < reservation: unused bytes return to other job.
        let p = allocate_batch_body_budgets(&[660, 3550], &[900, 0], 1242);
        assert_eq!(p.alloc, vec![660, 582]);
        assert_eq!(p.reserved, vec![660, 0]);

        // 3. Reserved job overflows its own reservation: unreserved job catches up on remainder
        //    rather than reserved job double-dipping beyond its floor.
        let p = allocate_batch_body_budgets(&[2000, 2000], &[900, 0], 1200);
        assert_eq!(p.alloc, vec![900, 300]);
        assert_eq!(p.reserved, vec![900, 0]);

        // 4. Abundant budget: unreserved job catches up to 900, then both split the surplus evenly.
        let p = allocate_batch_body_budgets(&[2000, 2000], &[900, 0], 2400);
        assert_eq!(p.alloc, vec![1200, 1200]);
        assert_eq!(p.reserved, vec![900, 0]);

        // 5. Short unreserved job stays verbatim and its unused remainder flows back to reserved job.
        let p = allocate_batch_body_budgets(&[2000, 150], &[900, 0], 1200);
        assert_eq!(p.alloc, vec![1050, 150]);
        assert_eq!(p.reserved, vec![900, 0]);

        // 6. Empty reserved job wastes zero bytes.
        let p = allocate_batch_body_budgets(&[0, 2000], &[900, 0], 1000);
        assert_eq!(p.alloc, vec![0, 1000]);
        assert_eq!(p.reserved, vec![0, 0]);

        // 7. Over-subscribed reservations fill smallest-first: the small one is honored in full,
        //    the larger one takes what is left.
        let p = allocate_batch_body_budgets(&[900, 300], &[900, 300], 800);
        assert_eq!(p.alloc, vec![500, 300]);
        assert_eq!(p.reserved, vec![500, 300]);

        // 8. A sibling asking for `usize::MAX` cannot starve a small reservation.
        let p = allocate_batch_body_budgets(&[600, 5000], &[600, usize::MAX], 1000);
        assert_eq!(p.alloc, vec![600, 400]);
        assert_eq!(p.reserved, vec![600, 400]);

        // 9. Equal reservations that don't fit split evenly.
        let p = allocate_batch_body_budgets(&[5000, 5000], &[usize::MAX, usize::MAX], 1001);
        assert_eq!(p.alloc, vec![501, 500]);

        // 10. Unreserved jobs keep up to BATCH_MIN_VISIBLE_BYTES (a failed job's short error
        //     line stays verbatim) even when a reservation asks for everything.
        let p = allocate_batch_body_budgets(&[3000, 37], &[usize::MAX, 0], 1500);
        assert_eq!(p.alloc, vec![1463, 37]);
        assert_eq!(p.reserved, vec![1463, 0]);

        let p = allocate_batch_body_budgets(&[3000, 20], &[1000, 0], 1000);
        assert_eq!(p.alloc, vec![980, 20]);

        let p = allocate_batch_body_budgets(&[500, 3000, 2000], &[900, 300, 0], 700);
        assert_eq!(p.alloc, vec![144, 300, 256]);
        assert_eq!(p.reserved, vec![144, 300, 0]);

        // 11. Under pressure, visibility and reservations each keep at least half the budget.
        let mut lens = vec![300; 10];
        lens.push(2000);
        let mut reqs = vec![0; 10];
        reqs.push(2000);
        let p = allocate_batch_body_budgets(&lens, &reqs, 2000);
        assert_eq!(p.alloc[10], 1000);
        assert!(p.alloc[..10].iter().all(|&a| a == 100), "{:?}", p.alloc);

        // 12. Zero budget allocates nothing.
        let p = allocate_batch_body_budgets(&[100, 200], &[usize::MAX, 0], 0);
        assert_eq!(p.alloc, vec![0, 0]);
        assert_eq!(p.reserved, vec![0, 0]);
    }

    #[test]
    fn batch_reservation_ties_are_funded_as_a_group_issue109() {
        for (budget, expected) in [
            (599, [300, 299]),
            (600, [300, 300]),
            (601, [301, 300]),
            (1000, [500, 500]),
            (1200, [600, 600]),
        ] {
            let p = allocate_batch_body_budgets(&[3000; 2], &[600; 2], budget);
            assert_eq!(p.alloc, expected, "budget={budget}");
            assert_eq!(p.reserved, expected, "budget={budget}");
        }

        // A smaller group fits first. The two equal needs come from different requests.
        let p = allocate_batch_body_budgets(&[600, 200, 800], &[usize::MAX, 200, 600], 800);
        assert_eq!(p.alloc, [300, 200, 300]);
        assert_eq!(p.reserved, p.alloc);

        // The first group that does not fit shares with the larger need too.
        let p = allocate_batch_body_budgets(&[400, 300, 300], &[400, 300, 300], 500);
        assert_eq!(p.alloc, [166, 167, 167]);
        assert_eq!(p.reserved, p.alloc);
    }

    #[test]
    fn batch_water_fill_respects_usize_max_issue109() {
        let max = usize::MAX;
        let mut alloc = [0; 2];
        let left = water_fill_budget(&mut alloc, &[max; 2], vec![0, 1], max);
        assert_eq!(left, 0);
        assert_eq!(alloc, [max / 2 + 1, max / 2]);

        let p = allocate_batch_body_budgets(&[max; 2], &[max; 2], max);
        assert_eq!(p.alloc, alloc);
        assert_eq!(p.reserved, alloc);
    }

    #[test]
    fn budgeted_batch_reservation_keeps_sibling_error_visible_issue109() {
        let big: String = (0..400)
            .map(|i| format!("{i}: bulk line payload payload payload\n"))
            .collect();
        let mut failed = mk_run("");
        failed.stderr = "error[E0425]: cannot find value `x` in this scope\n".into();
        failed.exit_code = 101;
        let batch = BatchOutput {
            results: vec![Ok(mk_run(&big)), Ok(failed)],
            total_elapsed_ms: 2,
        };
        let jobs = vec![
            BatchJob {
                id: None,
                cmd: "slice big.txt:1-400".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: Some(usize::MAX),
            },
            BatchJob {
                id: None,
                cmd: "cargo check".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
        ];
        // Exact line truncation leaves enough spare space to restore the short
        // error even when job 2 explicitly requested just one byte.
        for request in [None, Some(0), Some(1), Some(32)] {
            let mut jobs = jobs.clone();
            jobs[1].reserve_output_bytes = request;
            let out = format_budgeted_batch(&batch, &jobs, 1500, false);
            cleanup_test_spill(&out);
            assert!(out.len() <= 1500, "len={}:\n{out}", out.len());
            let job2 = &out[out.find("=== [2] cargo check ===").expect("missing job 2")..];
            assert!(
                job2.contains("error[E0425]: cannot find value `x` in this scope"),
                "failed sibling lost its error with request={request:?}:\n{job2}"
            );
            assert!(out.contains("0: bulk line"), "reserved job lost its head:\n{out}");
        }
    }

    #[test]
    fn tight_batch_keeps_failed_exact_read_stderr_issue109() {
        let bulk = "line of stdout\n".repeat(400);
        let mut failed = mk_run(&bulk);
        failed.stderr = "missing.txt: 無法開啟檔案\n".into();
        failed.exit_code = 1;
        let batch = BatchOutput {
            results: vec![Ok(mk_run(&bulk)), Ok(failed)],
            total_elapsed_ms: 2,
        };
        let first = BatchJob {
            id: None,
            cmd: "cat a.txt".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: Some(usize::MAX),
        };
        let second = BatchJob {
            cmd: "cat b.txt missing.txt".into(),
            reserve_output_bytes: None,
            ..first.clone()
        };
        let jobs = [first, second];
        // With both headers, footers and spill note, job 2 has less than 240 B.
        for compact in [false, true] {
            let out = format_budgeted_batch(&batch, &jobs, 650, compact);
            cleanup_test_spill(&out);
            assert!(out.len() <= 650, "{out}");
            let (_, second) = out.split_once("=== [2] cat b.txt missing.txt ===").unwrap();
            assert!(second.contains("[stderr]\nmissing.txt: 無法開啟檔案"), "{second}");
        }
    }

    #[test]
    fn budgeted_batch_reserve_output_bytes_repro_issue109() {
        // Exact Issue #109 sample.txt fixture:
        // line 1: "func(test)\n", lines 2..=101: "line001 example data 012345678901234567890123456789\n"
        let mut slice1 = String::from("==> sample.txt:1-12 (of 101) <==\n1: func(test)\n");
        for i in 1..=11 {
            slice1.push_str(&format!(
                "{}: line{i:03} example data 012345678901234567890123456789\n",
                i + 1
            ));
        }
        let mut slice2 = String::from("==> sample.txt:13-75 (of 101) <==\n");
        for i in 12..=74 {
            slice2.push_str(&format!(
                "{}: line{i:03} example data 012345678901234567890123456789\n",
                i + 1
            ));
        }

        let batch = BatchOutput {
            results: vec![Ok(mk_run(&slice1)), Ok(mk_run(&slice2))],
            total_elapsed_ms: 2,
        };

        // 1. Default allocation (no reservation) and explicit `Some(0)` remain identical.
        let default_jobs = vec![
            BatchJob {
                id: None,
                cmd: "slice sample.txt:1-12".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
            BatchJob {
                id: None,
                cmd: "slice sample.txt:13-75".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
        ];
        let zero_jobs = vec![
            BatchJob {
                reserve_output_bytes: Some(0),
                ..default_jobs[0].clone()
            },
            BatchJob {
                reserve_output_bytes: Some(0),
                ..default_jobs[1].clone()
            },
        ];
        let default_out = format_budgeted_batch(&batch, &default_jobs, 1500, false);
        let zero_out = format_budgeted_batch(&batch, &zero_jobs, 1500, false);
        cleanup_test_spill(&default_out);
        cleanup_test_spill(&zero_out);
        assert!(default_out.len() <= 1500, "default_out len={}", default_out.len());
        assert!(
            !default_out.contains("12: line011"),
            "default equal split should spill the tail of slice 1:\n{default_out}"
        );
        // Strip the spill handle and filename before comparing structural equality with Some(0).
        let strip_spill_path = |s: &str| {
            s.split("[batch output capped at")
                .next()
                .unwrap_or(s)
                .to_string()
        };
        assert_eq!(strip_spill_path(&default_out), strip_spill_path(&zero_out));

        // 2. Reserving 900 bytes for the first slice keeps ALL 12 lines inline AND preserves a preview of slice 2.
        let reserved_jobs = vec![
            BatchJob {
                reserve_output_bytes: Some(900),
                ..default_jobs[0].clone()
            },
            default_jobs[1].clone(),
        ];
        let reserved_out = format_budgeted_batch(&batch, &reserved_jobs, 1500, false);
        cleanup_test_spill(&reserved_out);
        assert!(
            reserved_out.len() <= 1500,
            "reserved_out exceeded 1500B ({}B):\n{reserved_out}",
            reserved_out.len()
        );
        assert!(reserved_out.contains("1: func(test)"), "{reserved_out}");
        assert!(
            reserved_out.contains("12: line011 example data 012345678901234567890123456789"),
            "first slice lost its last line:\n{reserved_out}"
        );
        // Verify job 1 section itself has no truncation marker while job 2 has a preview + batch spill.
        let job2_pos = reserved_out
            .find("=== [2] slice sample.txt:13-75 ===")
            .expect("missing job 2 header");
        let job1_section = &reserved_out[..job2_pos];
        let job2_section = &reserved_out[job2_pos..];
        assert!(
            !job1_section.contains("[truncated"),
            "job 1 should be verbatim:\n{job1_section}"
        );
        assert!(
            job2_section.contains("13: line012"),
            "job 2 lost its preview:\n{job2_section}"
        );
        assert!(
            reserved_out.contains("[batch output capped at"),
            "missing batch spill footer:\n{reserved_out}"
        );
    }

    #[test]
    fn slice_overflow_oversized_first_line_emits_clipped_content_not_self_loop() {
        let huge_line = "a".repeat(10_000);
        let text = format!("==> minified.js:1-2 (of 2) <==\n{huge_line}\nb\n");
        let rendered = format_slice_overflow(&text, 1024, &JumpHint::None);
        assert!(rendered.len() <= 1024, "exceeded budget: {}", rendered.len());
        assert!(rendered.contains("==> minified.js:1-2"), "missing header: {rendered}");
        assert!(rendered.contains("aaaaaaaaaa"), "missing clipped line content: {rendered}");
        assert!(rendered.contains("clipped mid-line"), "missing clip marker: {rendered}");
        assert!(
            !rendered.contains("continue: slice minified.js:1-2"),
            "self-referential cursor: {rendered}"
        );
        assert!(
            rendered.contains("continue: slice minified.js:2-2"),
            "expected continuation at line 2: {rendered}"
        );

        // Same oversized first line in a later section: earlier sections stay intact and the
        // cursor advances past the clipped line instead of re-requesting it.
        let text2 = format!(
            "==> a.txt:1-1 (of 1) <==\nshort\n\n==> b.js:1-3 (of 3) <==\n{huge_line}\nx\ny\n"
        );
        let rendered2 = format_slice_overflow(&text2, 1024, &JumpHint::None);
        assert!(rendered2.len() <= 1024, "exceeded budget: {}", rendered2.len());
        assert!(rendered2.contains("short"), "lost earlier section: {rendered2}");
        assert!(rendered2.contains("aaaaaaaaaa"), "missing clipped content: {rendered2}");
        assert!(
            !rendered2.contains("b.js:1-3]") && rendered2.contains("continue: slice b.js:2-3"),
            "cursor must advance past clipped line: {rendered2}"
        );

        // Single-line slice: nothing left to continue, so mark the mid-line truncation.
        let text3 = format!("==> one.js:1-1 (of 1) <==\n{huge_line}\n");
        let rendered3 = format_slice_overflow(&text3, 1024, &JumpHint::None);
        assert!(rendered3.len() <= 1024, "exceeded budget: {}", rendered3.len());
        assert!(rendered3.contains("aaaaaaaaaa"), "{rendered3}");
        assert!(rendered3.contains("[truncated mid-line at one.js:L1]"), "{rendered3}");
    }

    #[test]
    fn json_escaped_len_matches_serde_json_across_ascii_utf8_and_control_bytes() {
        let samples = [
            "",
            "clean ascii prose without escapes",
            "🦀αβγ…日本語\u{10348}",
            "\"quoted\" and \\backslash\\ C:\\Users\\Windows 11\\fastsh.exe",
            "line1\r\nline2\nline3\tcol2",
            "\x08backspace\x0Cformfeed",
            "\x00\x01\x02\x1b\x1f\x7f",
            "mixed \"quote\" \\\r\n\t\x08\x0C\x01\x1F — UTF-8 漢字 🚀!",
        ];
        for s in samples {
            let expected = serde_json::to_string(s).unwrap().len() - 2;
            assert_eq!(
                json_escaped_len(s),
                expected,
                "mismatch for sample {s:?}"
            );
        }
        // Exhaustively verify every single ASCII byte 0x00..=0x7F individually.
        for b in 0u8..=0x7F {
            let ch = b as char;
            let s = ch.to_string();
            let expected = serde_json::to_string(&s).unwrap().len() - 2;
            assert_eq!(
                json_escaped_len(&s),
                expected,
                "mismatch for byte 0x{b:02X}"
            );
        }
    }

    #[test]
    fn antigravity_wire_cap_and_enforce_wire_budget_preserve_clean_prose_and_cap_escaped_payloads() {
        assert_eq!(antigravity_wire_cap(0), None);
        assert_eq!(antigravity_wire_cap(4_000), Some(9_200));
        assert_eq!(antigravity_wire_cap(8_800), Some(9_200));
        assert_eq!(antigravity_wire_cap(8_801), None);
        assert_eq!(antigravity_wire_cap(16_384), None);

        // 1. 8,500 B clean prose stays 100% whole without any re-render penalty.
        let mut clean_prose = String::new();
        while clean_prose.len() + 85 <= 8_500 {
            clean_prose.push_str(
                "Clean technical prose sentence without dense quotes or control characters here!!\n",
            );
        }
        while clean_prose.len() < 8_500 {
            clean_prose.push('a');
        }
        assert_eq!(clean_prose.len(), 8_500);
        assert!(json_escaped_len(&clean_prose) <= 9_200);
        let mut prose_calls = 0usize;
        let kept_prose = enforce_wire_budget(8_800, 9_200, |cap| {
            prose_calls += 1;
            format_capped_run(&mk_run(&clean_prose), cap, false)
        });
        assert_eq!(prose_calls, 1, "clean prose should fit on pass 1");
        assert!(
            kept_prose.starts_with(&clean_prose),
            "8,500 B clean prose must stay whole"
        );
        assert!(json_escaped_len(&kept_prose) <= 9_200);

        // 2. 7,600 B quote-heavy JSON (`"` x 2,500): fits raw 8,800 B cap, exceeds 9,500 B escaped!
        let mut quote_heavy = String::from("{");
        for i in 0..625 {
            if i > 0 {
                quote_heavy.push(',');
            }
            quote_heavy.push_str(&format!("\"k{i:03}\":\"v\""));
        }
        quote_heavy.push('}');
        while quote_heavy.len() < 7_600 {
            quote_heavy.push('"');
        }
        assert!(quote_heavy.len() <= 8_000);
        assert!(
            json_escaped_len(&quote_heavy) > 9_500,
            "fixture must cross 9,500 B escaped: {}",
            json_escaped_len(&quote_heavy)
        );
        let capped_quotes = enforce_wire_budget(8_800, 9_200, |cap| {
            format_capped_run(&mk_run(&quote_heavy), cap, false)
        });
        assert!(
            json_escaped_len(&capped_quotes) <= 9_200,
            "quote-heavy escaped len exceeded 9200: {}",
            json_escaped_len(&capped_quotes)
        );

        // 3. CRLF-heavy logs (`\r\n` = 4 escaped bytes) + Windows backslash paths (`\\`).
        let mut crlf_paths = String::new();
        for i in 0..400 {
            crlf_paths.push_str(&format!(
                "C:\\Users\\Dev\\Project\\subdir_{i:03}\\src\\module\\file.rs\r\n"
            ));
        }
        let capped_crlf = enforce_wire_budget(8_800, 9_200, |cap| {
            format_capped_run_for_cmd(&mk_run(&crlf_paths), "cat paths.txt", cap, false)
        });
        assert!(
            json_escaped_len(&capped_crlf) <= 9_200,
            "CRLF/path escaped len exceeded 9200: {}",
            json_escaped_len(&capped_crlf)
        );

        // 4. Control-character payload (`\x01` = 6 escaped bytes each) + fenced code safety.
        let ctrl_payload = format!("```rust\n{}\n```\n", "\x01\x02abc".repeat(2_000));
        let capped_ctrl = enforce_wire_budget(8_800, 9_200, |cap| {
            ctrl_payload[..floor_char_boundary(&ctrl_payload, cap.min(ctrl_payload.len()))]
                .to_string()
        });
        assert!(
            json_escaped_len(&capped_ctrl) <= 9_200,
            "control-char escaped len exceeded 9200: {}",
            json_escaped_len(&capped_ctrl)
        );
        assert!(
            scan_unclosed_fence(&capped_ctrl).is_none(),
            "wire trim left unclosed code fence:\n{capped_ctrl}"
        );
    }

    #[test]
    fn overflow_formatters_preserve_mixed_crlf_and_lf_and_clipped_first_line_does_not_skip_l1() {
        // Mixed CRLF and LF lines: neither uniform LF nor uniform CRLF conversion can pass!
        let mut mixed = String::from("alpha_crlf\r\nbeta_lf\ngamma_crlf\r\ndelta_lf\n");
        for i in 0..80 {
            if i % 2 == 0 {
                mixed.push_str(&format!("tail_crlf_{i:02}_padding_text\r\n"));
            } else {
                mixed.push_str(&format!("tail_lf_{i:02}_padding_text\n"));
            }
        }

        let exact = format_exact_read_overflow(
            &mixed,
            &ExactReadKind::Cat,
            Some("mixed.txt"),
            320,
            &JumpHint::None,
        );
        assert!(exact.len() <= 320);
        assert!(
            exact.starts_with("alpha_crlf\r\nbeta_lf\ngamma_crlf\r\ndelta_lf\n"),
            "exact-read overflow altered mixed EOLs:\n{exact:?}"
        );
        assert!(!exact.contains("beta_lf\r\n"), "LF was falsely converted to CRLF");

        let slice_in = format!("==> mixed.txt:1-84 (of 84) <==\r\n{mixed}");
        let sliced = format_slice_overflow(&slice_in, 360, &JumpHint::None);
        assert!(sliced.len() <= 360);
        assert!(
            sliced.starts_with(
                "==> mixed.txt:1-84 (of 84) <==\r\nalpha_crlf\r\nbeta_lf\ngamma_crlf\r\ndelta_lf\n"
            ),
            "slice overflow altered mixed EOLs:\n{sliced:?}"
        );

        let mut search_mixed = String::from(
            "a.rs:1:first_crlf\r\na.rs:2:second_lf\nb.rs:3:third_crlf\r\nb.rs:4:fourth_lf\n",
        );
        for i in 5..90 {
            search_mixed.push_str(&format!("c.rs:{i}:extra_match_padding_{i}\r\n"));
        }
        let searched = format_search_overflow(&search_mixed, 360, &JumpHint::None);
        assert!(searched.len() <= 360);
        assert!(
            searched.starts_with(
                "a.rs:1:first_crlf\r\na.rs:2:second_lf\nb.rs:3:third_crlf\r\n"
            ),
            "search overflow altered mixed EOLs:\n{searched:?}"
        );

        // Clipped first line bugfix: kept must be 0 so `continue: slice` starts at L1, not L2!
        let huge_first = format!("{}\r\nline_two\r\n", "x".repeat(4_000));
        let split = split_lines_with_eol(&huge_first);
        let (kept, prefix) = take_lossless_line_prefix(&split, 200);
        assert_eq!(kept, 0, "clipped first line must not count as a full kept line");
        assert!(!prefix.is_empty() && prefix.len() <= 200);

        let cat_clipped = format_exact_read_overflow(
            &huge_first,
            &ExactReadKind::Cat,
            Some("big.rs"),
            300,
            &JumpHint::None,
        );
        assert!(cat_clipped.len() <= 300);
        assert!(
            cat_clipped.contains("continue: slice big.rs:1-2"),
            "clipped L1 must continue from L1, not L2:\n{cat_clipped}"
        );

        // Even a 1-line oversized file must still emit a truncation marker instead of rem == 0!
        let single_huge = "z".repeat(4_000);
        let one_line_out = format_exact_read_overflow(
            &single_huge,
            &ExactReadKind::Cat,
            Some("one.json"),
            300,
            &JumpHint::None,
        );
        assert!(
            one_line_out.contains("continue: slice one.json:1-1"),
            "1-line clipped file lost truncation marker:\n{one_line_out}"
        );
    }

    #[test]
    fn exact_read_overflow_summaries_prioritize_continue_and_parse_diffs_accurately() {
        let mut rs_file = String::new();
        for i in 0..30 {
            rs_file.push_str(&format!("// header comment line {i:02}\n"));
        }
        rs_file.push_str("pub fn alpha_handler(x: i32) -> i32 {\n    x + 1\n}\n");
        rs_file.push_str("pub struct BetaConfig {\n    pub port: u16,\n}\n");

        let spill_hint = JumpHint::SpillFile {
            path: r"C:\Temp\fastsh-out-1-2-3.txt".into(),
            is_batch: false,
            handle: None,
            bytes: 0,
            lines: 0,
        };

        // (a) Comfortable slack -> omitted outline summary appears alongside continue + spill.
        let with_outline = format_exact_read_overflow(
            &rs_file,
            &ExactReadKind::Cat,
            Some("src/demo.rs"),
            750,
            &spill_hint,
        );
        assert!(with_outline.len() <= 750, "{}", with_outline.len());
        assert!(with_outline.contains("continue: slice src/demo.rs:"), "{with_outline}");
        assert!(with_outline.contains("[omitted outline (2 symbols):"), "{with_outline}");
        assert!(with_outline.contains("pub fn alpha_handler"), "{with_outline}");
        assert!(with_outline.contains("pub struct BetaConfig"), "{with_outline}");
        assert!(with_outline.contains("full output saved to:"), "{with_outline}");

        // (b) Tight budget -> summary drops FIRST while `continue: slice` survives!
        let tight = format_exact_read_overflow(
            &rs_file,
            &ExactReadKind::Cat,
            Some("src/demo.rs"),
            190,
            &spill_hint,
        );
        assert!(tight.len() <= 190, "{}", tight.len());
        assert!(
            tight.contains("continue: slice src/demo.rs:"),
            "tight budget evicted continue cursor:\n{tight}"
        );
        assert!(
            !tight.contains("[omitted outline"),
            "tight budget failed to drop summary first:\n{tight}"
        );

        // (c) SQL `--- comment` (and `+++ comment`) inside a hunk are NOT miscounted as headers!
        let sql_diff = "\
diff --git a/migrations/01.sql b/migrations/01.sql
--- a/migrations/01.sql
+++ b/migrations/01.sql
@@ -1,4 +1,4 @@
 SELECT 1;
--- old SQL section divider comment
+++ new SQL section divider comment
-DROP TABLE old_items;
+CREATE TABLE new_items (id INT);
 SELECT 2;
diff --git a/migrations/02.sql b/migrations/02.sql
--- a/migrations/02.sql
+++ b/migrations/02.sql
@@ -10,1 +10,2 @@
 SELECT 3;
+INSERT INTO new_items VALUES (1);
";
        let sql_lines: Vec<&str> = sql_diff.lines().collect();
        let sql_summary = summarize_omitted_diff_from(&sql_lines, 0, 400).unwrap();
        assert!(
            sql_summary.contains("2 file(s), 2 hunk(s)"),
            "SQL comments corrupted file/hunk counts: {sql_summary}"
        );
        assert!(
            sql_summary.contains("migrations/01.sql (+2/-2)"),
            "expected +2/-2 in 01.sql: {sql_summary}"
        );
        assert!(
            sql_summary.contains("migrations/02.sql (+1/-0)"),
            "expected +1/-0 in 02.sql: {sql_summary}"
        );

        // Mid-hunk split (`kept = 4`, right before `--- old SQL section divider comment`) still
        // knows we are inside `migrations/01.sql`'s active hunk!
        let mid_hunk = summarize_omitted_diff_from(&sql_lines, 4, 400).unwrap();
        assert!(
            mid_hunk.contains("2 file(s), 1 hunk(s)"),
            "mid-hunk split miscounted SQL comment as file header: {mid_hunk}"
        );
        assert!(
            mid_hunk.contains("migrations/01.sql (+2/-2)"),
            "mid-hunk 01.sql stats wrong: {mid_hunk}"
        );

        // (d) fastsh plain `--- fileA` / `+++ fileB` unified diff headers (per `text_ops.rs:1782`).
        let plain_diff = [
            "--- old/config.toml",
            "+++ new/config.toml",
            "@@ -1,2 +1,3 @@",
            " port = 8080",
            "-host = \"0.0.0.0\"",
            "+host = \"127.0.0.1\"",
            "+tls = true",
        ];
        let plain_summary = summarize_omitted_diff(&plain_diff, 400).unwrap();
        assert!(
            plain_summary.contains("1 file(s), 1 hunk(s) — new/config.toml (+2/-1)"),
            "fastsh plain unified diff header not recognized: {plain_summary}"
        );
    }

    #[test]
    fn batch_failure_count_weighted_overflow_and_conditional_dedup() {
        let mk_job = |cmd: &str| BatchJob {
            id: None,
            cmd: cmd.to_string(),
            cwd: None,
            timeout_ms: None,
            after: Vec::new(),
            after_any: Vec::new(),
            reserve_output_bytes: None,
        };

        // 1. `#142`: exit-1 `rg`/`test`/`diff` misses with empty stderr are NOT counted as failed.
        let mut rg_miss = mk_run("");
        rg_miss.exit_code = 1;
        let mut test_false = mk_run("");
        test_false.exit_code = 1;
        let mut real_fail = mk_run("");
        real_fail.exit_code = 2;
        real_fail.stderr = "rg: invalid pattern\n".into();

        let no_fail_batch = BatchOutput {
            results: vec![Ok(rg_miss.clone()), Ok(test_false.clone())],
            total_elapsed_ms: 4,
        };
        let no_fail_jobs = vec![mk_job("rg needle src"), mk_job("test a = b")];
        let rendered_ok = format_budgeted_batch(&no_fail_batch, &no_fail_jobs, 8_800, false);
        assert!(
            !rendered_ok.contains("failed"),
            "exit-1 search/test misses must not report failed:\n{rendered_ok}"
        );

        let one_fail_batch = BatchOutput {
            results: vec![Ok(rg_miss), Ok(real_fail)],
            total_elapsed_ms: 4,
        };
        let one_fail_jobs = vec![mk_job("rg needle src"), mk_job("rg '(' src")];
        let rendered_fail = format_budgeted_batch(&one_fail_batch, &one_fail_jobs, 8_800, false);
        assert!(
            rendered_fail.contains("1 failed"),
            "expected exactly 1 failed:\n{rendered_fail}"
        );

        // 2. Default fitting output (`compact == false`, fits budget) NEVER alters identical jobs!
        let repeated_body = "identical non-trivial line of output from command\n";
        let dup_jobs = vec![mk_job("echo a"), mk_job("echo b")];
        let dup_batch = BatchOutput {
            results: vec![Ok(mk_run(repeated_body)), Ok(mk_run(repeated_body))],
            total_elapsed_ms: 3,
        };
        let default_fit = format_budgeted_batch(&dup_batch, &dup_jobs, 8_800, false);
        assert_eq!(
            default_fit.matches(repeated_body).count(),
            2,
            "default fitting batch altered output:\n{default_fit}"
        );
        assert!(!default_fit.contains("[same as #1]"), "{default_fit}");

        // With `compact == true`, `[same as #1]` deduplicates both identical successes and identical validation errors.
        let compact_fit = format_budgeted_batch(&dup_batch, &dup_jobs, 8_800, true);
        assert_eq!(compact_fit.matches(repeated_body).count(), 1, "{compact_fit}");
        assert!(compact_fit.contains("[same as #1]"), "{compact_fit}");

        let val_err = "duplicate job id 'dup' in run_batch".to_string();
        let err_batch = BatchOutput {
            results: vec![Err(val_err.clone()), Err(val_err.clone()), Err(val_err.clone())],
            total_elapsed_ms: 0,
        };
        let err_jobs = vec![mk_job("echo 1"), mk_job("echo 2"), mk_job("echo 3")];
        let default_err = format_budgeted_batch(&err_batch, &err_jobs, 8_800, false);
        assert_eq!(default_err.matches(&val_err).count(), 3, "{default_err}");
        let compact_err = format_budgeted_batch(&err_batch, &err_jobs, 8_800, true);
        assert_eq!(compact_err.matches(&val_err).count(), 1, "{compact_err}");
        assert_eq!(compact_err.matches("[same as #1]").count(), 2, "{compact_err}");

        // 3. Overflowing batch weights budget toward failed job AND collapses duplicate passing jobs.
        let big_pass = "passing verbose output line padding 1234567890\n".repeat(60);
        let mut fail_diag = mk_run("");
        fail_diag.exit_code = 101;
        fail_diag.stderr = format!(
            "{}error[E0308]: CRITICAL_ROOT_CAUSE_TOKEN mismatched types\n",
            "context line before error\n".repeat(25)
        );
        let overflow_batch = BatchOutput {
            results: vec![
                Ok(mk_run(&big_pass)),
                Ok(mk_run(&big_pass)),
                Ok(mk_run(&big_pass)),
                Ok(fail_diag),
            ],
            total_elapsed_ms: 12,
        };
        let overflow_jobs = vec![
            mk_job("cat a.log"),
            mk_job("cat b.log"),
            mk_job("cat c.log"),
            mk_job("cargo check"),
        ];
        let overflow_out = format_budgeted_batch(&overflow_batch, &overflow_jobs, 2_200, false);
        // Clean up spill file created by overflow test.
        if let Some(path_str) = overflow_out
            .split("full batch saved to: ")
            .nth(1)
            .and_then(|after| after.split(']').next())
        {
            let _ = std::fs::remove_file(path_str.trim());
        }
        assert!(overflow_out.len() <= 2_200, "{}", overflow_out.len());
        assert!(
            overflow_out.contains("CRITICAL_ROOT_CAUSE_TOKEN"),
            "weighted budget lost failed job diagnostic:\n{overflow_out}"
        );
        assert_eq!(
            overflow_out.matches("[same as #1]").count(),
            2,
            "overflowing batch should collapse duplicate passing jobs:\n{overflow_out}"
        );
    }

    #[test]
    fn under_cap_fetch_keeps_readme_example_and_query_signature() {
        let mut readme = String::from(
            "# Serde\n\nbadges\n\n## Serde in action\n\n```rust\nstruct Point { x: i32, y: i32 }\nfn main() { let _ = Point { x: 1, y: 2 }; }\n```\n\n",
        );
        for i in 0..70 {
            readme.push_str(&format!("more prose line {i} about serialize and deserialize.\n"));
        }
        assert!(readme.len() > 3_000 && readme.len() < 8_000);
        let mut run = mk_run(&readme);
        run.source_ref = Some(SourceRef {
            url: "https://raw.githubusercontent.com/serde-rs/serde/master/README.md".into(),
            cache_path: None,
            kind: "md".into(),
            query: None,
            keep_links: false,
            filtered: false,
        });
        let kept = format_capped_run_measured(&run, 8_800, false);
        assert!(kept.text.contains("struct Point"), "{}", kept.text);
        assert!(kept.text.contains("fn main()"), "{}", kept.text);
        assert!(!kept.text.contains("--- map"), "{}", kept.text);
        assert!(!kept.spilled);
    }

    #[test]
    fn short_and_unlimited_outputs_close_open_markdown_fences_before_footer() {
        let open_run = mk_run("```rust\n");
        for cap in [0usize, 128, 32, 16] {
            let out = format_capped_run(&open_run, cap, false);
            if cap > 0 {
                assert!(out.len() <= cap, "run cap {cap} exceeded: {}B", out.len());
            }
            assert!(
                scan_unclosed_fence(&out).is_none(),
                "unclosed fence in run cap={cap}:\n{out}"
            );
        }
        let balanced = mk_run("```rust\nlet x = 1;\n```\n");
        let bal_out = format_capped_run(&balanced, 128, false);
        assert_eq!(
            bal_out.lines().filter(|l| l.trim().starts_with("```")).count(),
            2
        );

        let jobs = vec![BatchJob {
            id: None,
            cmd: "echo fence".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
        }];
        let batch = BatchOutput {
            results: vec![Ok(open_run)],
            total_elapsed_ms: 1,
        };
        for cap in [0usize, 512, 64, 16] {
            let out = format_budgeted_batch(&batch, &jobs, cap, false);
            if cap > 0 {
                assert!(out.len() <= cap, "batch cap {cap} exceeded: {}B", out.len());
            }
            assert!(
                scan_unclosed_fence(&out).is_none(),
                "unclosed fence in batch cap={cap}:\n{out}"
            );
        }
    }

    #[test]
    fn overflowing_filtered_fetch_names_lines_of_the_document() {
        let cache_file =
            std::env::temp_dir().join(format!("fastsh-render-off-{}.txt", std::process::id()));
        let mut doc = String::from("# Guide\n\n");
        for i in 0..400 {
            doc.push_str(&format!(
                "## Topic {i}\n\nText about subject number {i}, long enough to fill it.\n\n"
            ));
        }
        std::fs::write(&cache_file, &doc).unwrap();
        let lines: Vec<&str> = doc.lines().collect();
        let src = SourceRef {
            url: "https://docs.example.test/offset".into(),
            cache_path: Some(cache_file.clone()),
            kind: "md".into(),
            query: None,
            keep_links: false,
            filtered: true,
        };
        for first in [1, 803] {
            let body = format!(
                "{}\n\n[showing lines {first}-1202 of {} — omit --lines for all]",
                lines[first - 1..1202].join("\n"),
                lines.len()
            );
            assert_eq!(filtered_line_offset(&src, &body), first - 1);
            let out = render_source_ref(&src, &body, 1_800);
            let mut seen = 0;
            // Every "L<n>" jump target that names a topic must be that topic's line.
            for row in out.lines().filter(|row| row.contains("Topic ")) {
                let number_after = |mark: &str| -> Option<usize> {
                    let rest = &row[row.find(mark)? + mark.len()..];
                    let end = rest
                        .find(|ch: char| !ch.is_ascii_digit())
                        .unwrap_or(rest.len());
                    rest[..end].parse().ok()
                };
                if let (Some(line), Some(topic)) = (number_after("L"), number_after("Topic ")) {
                    assert_eq!(lines[line - 1], format!("## Topic {topic}"), "{out}");
                    seen += 1;
                }
            }
            assert!(seen > 0, "no line labels:\n{out}");
        }
        assert_eq!(filtered_line_offset(&src, "not in the document"), 0);
        let _ = std::fs::remove_file(&cache_file);
    }
}
