use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use deno_task_shell::{
    ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader, ShellPipeWriter,
};
use futures::future::LocalBoxFuture;
use futures::FutureExt;
use grep_matcher::{Captures, Matcher};
use grep_regex::RegexMatcherBuilder;

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::atomic_fs::write_atomic_safe;
use crate::diff::{self, DiffOp};
use crate::workspace_cache;

use super::fence::{
    canonicalize_clean, check_path_within_root_access, is_null_device, paths_equal_ci,
    raw_implies_dir_target, validate_safe_write_path_components, ExecCtx, PathAccess,
};
use super::fs_ops::arg_strings;

// ============================================================================
// Line splitting that keeps each record's own line ending
// ============================================================================

/// Splits `s` into `(line_without_eol, eol)` records where `eol` is `"\r\n"`,
/// `"\n"`, or `""` (only for an unterminated final record). A trailing line
/// ending never yields an extra empty record; a lone `\r` stays in the line.
pub(crate) fn split_lines_with_eol(s: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut rest = s;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let bytes = rest.as_bytes();
        let Some(nl) = memchr::memchr(b'\n', bytes) else {
            let line = rest;
            rest = &rest[rest.len()..];
            return Some((line, &line[line.len()..]));
        };
        let eol_start = if nl > 0 && bytes[nl - 1] == b'\r' {
            nl - 1
        } else {
            nl
        };
        let line = &rest[..eol_start];
        let eol = &rest[eol_start..=nl];
        rest = &rest[nl + 1..];
        Some((line, eol))
    })
}

/// Line ending used most often in `s` (`"\r\n"` only when CRLF records
/// outnumber bare-LF records; `"\n"` otherwise, including when `s` has none).
fn dominant_eol(s: &str) -> &'static str {
    let lf_total = memchr::memchr_iter(b'\n', s.as_bytes()).count();
    let crlf = s.matches("\r\n").count();
    if crlf > lf_total - crlf {
        "\r\n"
    } else {
        "\n"
    }
}

/// Like `read_text_inputs`, but keeps each record's own line ending so 1:1 line
/// builtins can write `\r\n` records back as `\r\n` and `\n` records as `\n`.
/// An unterminated final record of an input gets that input's dominant line
/// ending, so reordering (e.g. `sort`) can never glue two records together.
pub(crate) fn read_text_inputs_with_eol(
    files: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: &ShellPipeReader,
    cmd_name: &str,
    stderr: &mut ShellPipeWriter,
) -> Result<Vec<(String, &'static str)>, i32> {
    let records = read_text_records(files, cwd, ctx, stdin, cmd_name, stderr)?;
    Ok(records
        .into_iter()
        .map(|(line, eol, _)| (line, eol))
        .collect())
}

/// Most memory that one built-in spends on its piped input.
pub(crate) const MAX_STDIN: usize = 4 << 30;
/// What a command that splits its input into `String`s keeps for each line beside the text.
pub(crate) const LINE_RECORD: usize = 64;

/// Reads `stdin` to its end. `per_line` is what the caller will need for each line on top.
/// A timeout, a cancel and an input without end stop it with an error.
pub(crate) fn read_stdin(
    stdin: &ShellPipeReader,
    ctx: &ExecCtx,
    per_line: usize,
) -> std::io::Result<Vec<u8>> {
    read_stdin_until(stdin, ctx, per_line, None::<fn(&[u8], usize) -> bool>)
}

/// Like `read_stdin`, but ends as soon as `settled` finds that the whole lines so far decide the
/// result. It gets all that has arrived and the length of these lines. The producer then sees a
/// closed pipe, which is what ends `yes | grep -m1 y`.
pub(super) fn read_stdin_until(
    stdin: &ShellPipeReader,
    ctx: &ExecCtx,
    per_line: usize,
    settled: Option<impl FnMut(&[u8], usize) -> bool>,
) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::new();
    // What a file has left belongs to the next command, so only pipes stop early.
    let mut settled = settled.filter(|_| matches!(stdin, ShellPipeReader::OsPipe(_)));
    let mut needed = 0;
    let mut reader = stdin.clone();
    let mut chunk = [0u8; 16 * 1024];
    let mut checked = 0;
    let mut spent = Duration::ZERO;
    let start = Instant::now();
    loop {
        let n = match reader.read(&mut chunk) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            n => n?,
        };
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            // At the time limit the result covers what has come so far, unless that takes long.
            if data.len() + n <= 4 * 1024 * 1024 {
                data.extend_from_slice(&chunk[..n]);
                return Ok(data);
            }
            return Err(std::io::Error::other("stopped before the end of the input"));
        }
        if n == 0 {
            return Ok(data);
        }
        needed += n;
        if per_line > 0 {
            needed += per_line * memchr::memchr_iter(b'\n', &chunk[..n]).count();
        }
        if needed > MAX_STDIN {
            return Err(std::io::Error::other(
                "the piped input needs more than 4 GiB of memory; write it to a file and use the program from Git for Windows",
            ));
        }
        let before = data.len();
        data.extend_from_slice(&chunk[..n]);
        let Some(settled) = &mut settled else {
            continue;
        };
        let Some(end) = chunk[..n].iter().rposition(|b| *b == b'\n') else {
            continue;
        };
        // Each check looks at everything again. Under a steady stream that waits until there is
        // much more to see; a slow one is checked as it comes.
        let lines = before + end + 1;
        if lines < checked + checked / 2 && spent * 4 > start.elapsed() {
            continue;
        }
        let began = Instant::now();
        if settled(&data, lines) {
            data.truncate(lines);
            return Ok(data);
        }
        spent += began.elapsed();
        checked = lines;
    }
}

/// Whether whole lines from the start of an input can be read without the rest of it. In UTF-16
/// a line feed byte is only half of a character, the other half is zero.
pub(crate) fn stands_alone(lines: &[u8], nul_is_text: bool) -> bool {
    let utf16 = lines.starts_with(&[0xFF, 0xFE]) || lines.starts_with(&[0xFE, 0xFF]);
    let half_feed = |pair: &[u8]| matches!(pair, [0, b'\n'] | [b'\n', 0]);
    !utf16 && (nul_is_text || !lines.windows(2).any(half_feed))
}

/// Like `read_text_inputs_with_eol`; the last field tells whether the record had a line ending.
pub(crate) fn read_text_records(
    files: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: &ShellPipeReader,
    cmd_name: &str,
    stderr: &mut ShellPipeWriter,
) -> Result<Vec<(String, &'static str, bool)>, i32> {
    let targets = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files.to_vec()
    };
    let mut lines = Vec::new();
    for f in targets {
        let data: std::sync::Arc<Vec<u8>> = if f == "-" {
            match read_stdin(stdin, ctx, LINE_RECORD) {
                Ok(buf) => std::sync::Arc::new(buf),
                Err(e) => {
                    let _ = stderr.write_line(&format!("{cmd_name}: {f}: {e}"));
                    return Err(2);
                }
            }
        } else if is_null_device(&f) {
            std::sync::Arc::new(Vec::new())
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
        let invalid = push_records(&mut lines, &data, ctx);
        ctx.record_lossy_replacements(invalid);
    }
    Ok(lines)
}

/// Splits `data` into records and returns how many byte sequences could not be decoded.
fn push_records(lines: &mut Vec<(String, &'static str, bool)>, data: &[u8], ctx: &ExecCtx) -> usize {
    let decoded = crate::encoding::decode_bytes_smart(data, ctx.fallback_preference(), true);
    let fill = dominant_eol(&decoded.text);
    for (line, eol) in split_lines_with_eol(&decoded.text) {
        let (eol, terminated) = match eol {
            "\r\n" => ("\r\n", true),
            "\n" => ("\n", true),
            _ => (fill, false),
        };
        lines.push((line.to_string(), eol, terminated));
    }
    decoded.invalid_sequences
}

// ============================================================================
// Built-in: `sort`
// ============================================================================

pub(super) const SORT_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("reverse", Some('r'), Some("reverse")),
    FlagSpec::flag("numeric", Some('n'), Some("numeric-sort")),
    FlagSpec::flag("human", Some('h'), Some("human-numeric-sort")),
    FlagSpec::flag("version", Some('V'), Some("version-sort")),
    FlagSpec::flag("unique", Some('u'), Some("unique")),
    FlagSpec::flag("stable", Some('s'), Some("stable")),
    FlagSpec::flag("ignore_case", Some('f'), Some("ignore-case")),
    FlagSpec::flag("ignore_blanks", Some('b'), Some("ignore-leading-blanks")),
    FlagSpec::str("key", Some('k'), Some("key")),
    FlagSpec::str("field_sep", Some('t'), Some("field-separator")),
];

pub(super) struct SortCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for SortCommand {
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
                run_sort_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

/// The number at the start of `s` after blanks: its value, its text and what follows.
fn leading_number(s: &str) -> (f64, &str, &str) {
    let trimmed = s.trim_start_matches([' ', '\t']);
    let digits = trimmed.strip_prefix('-').unwrap_or(trimmed);
    let is_digit = |c: char| c.is_ascii_digit();
    let mut after = digits.trim_start_matches(is_digit);
    if let Some(fraction) = after.strip_prefix('.') {
        after = fraction.trim_start_matches(is_digit);
    }
    let text = &trimmed[..trimmed.len() - after.len()];
    (text.parse().unwrap_or(0.0), text, after)
}

/// The place of a size's unit for `sort -h`: a unit counts for more than the number before it.
fn human_unit(value: f64, after: &str) -> i8 {
    let units = "KMGTPEZY";
    let unit = match after.chars().next() {
        Some('k') => 1,
        Some(c) => units.find(c).map_or(0, |i| i as i8 + 1),
        None => 0,
    };
    if value < 0.0 { -unit } else if value == 0.0 { 0 } else { unit }
}

/// Compares numbers that are too long for an `f64` digit by digit.
fn compare_long_numbers(a: &str, b: &str) -> std::cmp::Ordering {
    let (a, b) = (leading_number(a).1, leading_number(b).1);
    if a.len().max(b.len()) < 16 {
        return std::cmp::Ordering::Equal;
    }
    let parts = |s: &str| -> (bool, String, String) {
        let digits = s.trim_start_matches('-');
        let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
        let (whole, fraction) = (whole.trim_start_matches('0'), fraction.trim_end_matches('0'));
        (s.starts_with('-'), whole.to_string(), fraction.to_string())
    };
    let ((negative, a_whole, a_part), (_, b_whole, b_part)) = (parts(a), parts(b));
    let size = (a_whole.len(), a_whole, a_part).cmp(&(b_whole.len(), b_whole, b_part));
    if negative { size.reverse() } else { size }
}

/// Length of the prefix of `s` before its file-suffix (`(\.[A-Za-z~][A-Za-z0-9~]*)*$`),
/// mirroring gnulib's `file_prefixlen` used by `sort -V`.
fn version_prefixlen(s: &[u8]) -> usize {
    let n = s.len();
    let mut prefixlen = 0;
    let mut i = 0;
    loop {
        if i == n {
            return prefixlen;
        }
        i += 1;
        prefixlen = i;
        while i + 1 < n && s[i] == b'.' && (s[i + 1].is_ascii_alphabetic() || s[i + 1] == b'~') {
            i += 2;
            while i < n && (s[i].is_ascii_alphanumeric() || s[i] == b'~') {
                i += 1;
            }
        }
    }
}

/// Sort weight of one byte in a version string; end-of-string sits between
/// `~` and every other byte (gnulib `filevercmp`'s `order`).
fn version_order(s: &[u8], pos: usize) -> i32 {
    if pos == s.len() {
        return -1;
    }
    let c = s[pos];
    if c.is_ascii_digit() {
        0
    } else if c.is_ascii_alphabetic() {
        c as i32
    } else if c == b'~' {
        -2
    } else {
        c as i32 + 256
    }
}

/// Debian-style version comparison (`verrevcmp`): numeric runs compare by
/// value, everything else by [`version_order`].
fn version_revcmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        let mut first_diff = 0i32;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ca = version_order(a, i);
            let cb = version_order(b, j);
            if ca != cb {
                return ca.cmp(&cb);
            }
            i += 1;
            j += 1;
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        while i < a.len() && j < b.len() && a[i].is_ascii_digit() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

/// GNU `sort -V` comparison (gnulib `filevercmp`): dotfile ordering, then
/// Debian version comparison that retries with file suffixes when the
/// suffix-less prefixes compare equal.
fn version_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if a.is_empty() {
        return if b.is_empty() {
            Ordering::Equal
        } else {
            Ordering::Less
        };
    }
    if b.is_empty() {
        return Ordering::Greater;
    }

    if a[0] == b'.' {
        if b[0] != b'.' {
            return Ordering::Less;
        }
        if a.len() == 1 {
            return if b.len() == 1 {
                Ordering::Equal
            } else {
                Ordering::Less
            };
        }
        if b.len() == 1 {
            return Ordering::Greater;
        }
        let a_dotdot = a[1] == b'.' && a.len() == 2;
        let b_dotdot = b[1] == b'.' && b.len() == 2;
        if a_dotdot {
            return if b_dotdot {
                Ordering::Equal
            } else {
                Ordering::Less
            };
        }
        if b_dotdot {
            return Ordering::Greater;
        }
    } else if b[0] == b'.' {
        return Ordering::Greater;
    }

    let a_prefix = version_prefixlen(a);
    let b_prefix = version_prefixlen(b);
    let one_pass_only = a_prefix == a.len() && b_prefix == b.len();
    let result = version_revcmp(&a[..a_prefix], &b[..b_prefix]);
    if result != Ordering::Equal || one_pass_only {
        result
    } else {
        version_revcmp(a, b)
    }
}

#[derive(Clone, Copy)]
struct SortKeySpec {
    start_col: Option<usize>,
    start_char: Option<usize>,
    end_col: Option<usize>,
    end_char: Option<usize>,
    numeric: bool,
    reverse: bool,
    human: bool,
    version: bool,
    ignore_case: bool,
    /// Whether blanks before the first and before the last field of the key are skipped.
    skip_start_blanks: bool,
    skip_end_blanks: bool,
}

#[derive(Clone, Copy)]
struct SortKeyVal {
    start: usize,
    end: usize,
    num: f64,
    unit: i8,
}

struct SortItem {
    line: String,
    eol: &'static str,
    keys: Vec<SortKeyVal>,
}

/// The bytes of `line` that a key compares; `sort` counts bytes, so a key can start inside a
/// character. Without `-t` a field starts with the blanks before it.
fn sort_key_span(line: &str, spec: SortKeySpec, field_sep: Option<char>) -> (usize, usize) {
    let is_blank = |c: char| c == ' ' || c == '\t';
    let after_blanks = |at: usize| line.len() - line[at..].trim_start_matches(is_blank).len();
    let next_field = |at: usize| match field_sep {
        Some(sep) => line[at..].find(sep).map_or(line.len(), |i| at + i + sep.len_utf8()),
        None => {
            let word = after_blanks(at);
            line[word..].find(is_blank).map_or(line.len(), |i| word + i)
        }
    };
    let nth_byte = |at: usize, n: usize| at.saturating_add(n).min(line.len());
    let field_start = |field: usize| {
        let mut at = 0;
        for _ in 1..field {
            if at == line.len() {
                break;
            }
            at = next_field(at);
        }
        at
    };
    let Some(first) = spec.start_col else {
        let start = if spec.skip_start_blanks { after_blanks(0) } else { 0 };
        return (start, line.len());
    };
    let mut start = field_start(first);
    if spec.skip_start_blanks {
        start = after_blanks(start);
    }
    start = nth_byte(start, spec.start_char.unwrap_or(1).saturating_sub(1));
    let end = match (spec.end_col, spec.end_char.unwrap_or(0)) {
        (None, _) => line.len(),
        (Some(last), 0) => {
            let at = field_start(last);
            match field_sep {
                Some(sep) => line[at..].find(sep).map_or(line.len(), |i| at + i),
                None => next_field(at),
            }
        }
        (Some(last), chars) => {
            let mut at = field_start(last);
            if spec.skip_end_blanks {
                at = after_blanks(at);
            }
            nth_byte(at, chars)
        }
    };
    (start, end.max(start))
}

fn parse_key_endpoint<'a>(part: &'a str, full_spec: &str) -> Result<(usize, Option<usize>, &'a str), String> {
    let digits_end = part
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(part.len());
    let col = part[..digits_end]
        .parse::<usize>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("sort: invalid key specification '{full_spec}'"))?;
    let mut rem = &part[digits_end..];
    let char_pos = if let Some(after_dot) = rem.strip_prefix('.') {
        let c_end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        if c_end == 0 {
            return Err(format!("sort: invalid key specification '{full_spec}'"));
        }
        let cp = after_dot[..c_end]
            .parse::<usize>()
            .map_err(|_| format!("sort: invalid key specification '{full_spec}'"))?;
        rem = &after_dot[c_end..];
        Some(cp)
    } else {
        None
    };
    Ok((col, char_pos, rem))
}

fn parse_sort_key_spec(spec: &str, globals: SortKeySpec) -> Result<SortKeySpec, String> {
    let mut parts = spec.split(',');
    let start_str = parts.next().unwrap_or("");
    let end_str = parts.next();
    if parts.next().is_some() {
        return Err(format!("sort: invalid key specification '{spec}'"));
    }

    let (start_col, start_char, start_mods) = parse_key_endpoint(start_str, spec)?;
    let (end_col, end_char, end_mods) = if let Some(es) = end_str {
        let (ec, echar, em) = parse_key_endpoint(es, spec)?;
        (Some(ec), echar, em)
    } else {
        (None, None, "")
    };

    let mut numeric = false;
    let mut reverse = false;
    let mut human = false;
    let mut version = false;
    let mut ignore_case = false;
    let inherits = start_mods.is_empty() && end_mods.is_empty();
    let skip_start_blanks = start_mods.contains('b') || (inherits && globals.skip_start_blanks);
    let skip_end_blanks = end_mods.contains('b') || (inherits && globals.skip_end_blanks);
    let mut any_mod = false;

    for ch in start_mods.chars().chain(end_mods.chars()) {
        match ch {
            'n' => {
                numeric = true;
                any_mod = true;
            }
            'r' => {
                reverse = true;
                any_mod = true;
            }
            'h' => {
                human = true;
                any_mod = true;
            }
            'V' => {
                version = true;
                any_mod = true;
            }
            'f' => {
                ignore_case = true;
                any_mod = true;
            }
            'b' => any_mod = true,
            other => {
                return Err(format!(
                    "sort: unsupported key modifier '-{other}' in '{spec}'"
                ));
            }
        }
    }

    if !any_mod {
        numeric = globals.numeric;
        reverse = globals.reverse;
        human = globals.human;
        version = globals.version;
        ignore_case = globals.ignore_case;
    }

    Ok(SortKeySpec {
        start_col: Some(start_col),
        start_char,
        end_col,
        end_char,
        numeric,
        reverse,
        human,
        version,
        ignore_case,
        skip_start_blanks,
        skip_end_blanks,
    })
}

/// A key as text, up to a character that the key cuts in two.
fn number_text(line: &str, start: usize, end: usize) -> &str {
    let end = (start..=end).rev().find(|&i| line.is_char_boundary(i)).unwrap_or(start);
    line.get(start..end).unwrap_or("")
}

fn compare_key_val(
    a_line: &str,
    b_line: &str,
    ka: SortKeyVal,
    kb: SortKeyVal,
    spec: SortKeySpec,
) -> std::cmp::Ordering {
    use std::cmp::Ordering::Equal;
    let sa = &a_line.as_bytes()[ka.start..ka.end];
    let sb = &b_line.as_bytes()[kb.start..kb.end];
    let ord = if spec.human || spec.numeric {
        let by_value = ka.unit.cmp(&kb.unit).then(ka.num.partial_cmp(&kb.num).unwrap_or(Equal));
        by_value.then_with(|| compare_long_numbers(number_text(a_line, ka.start, ka.end), number_text(b_line, kb.start, kb.end)))
    } else if spec.version {
        version_cmp(sa, sb)
    } else if spec.ignore_case {
        sa.iter().map(u8::to_ascii_uppercase).cmp(sb.iter().map(u8::to_ascii_uppercase))
    } else {
        sa.cmp(sb)
    };
    if spec.reverse {
        ord.reverse()
    } else {
        ord
    }
}

pub(super) fn run_sort_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("sort", SORT_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => {
            let _ = stderr.write_line(&msg);
            return 2;
        }
    };
    let global_spec = SortKeySpec {
        start_col: None,
        start_char: None,
        end_col: None,
        end_char: None,
        numeric: parsed.has("numeric"),
        reverse: parsed.has("reverse"),
        human: parsed.has("human"),
        version: parsed.has("version"),
        ignore_case: parsed.has("ignore_case"),
        skip_start_blanks: parsed.has("ignore_blanks"),
        skip_end_blanks: parsed.has("ignore_blanks"),
    };
    let unique = parsed.has("unique");
    let stable = unique || parsed.has("stable");
    let field_sep = parsed
        .last_str("field_sep")
        .and_then(|v| v.chars().next());

    let mut key_specs: Vec<SortKeySpec> = Vec::new();
    for k in parsed.strs("key") {
        match parse_sort_key_spec(k, global_spec) {
            Ok(spec) => key_specs.push(spec),
            Err(msg) => {
                let _ = stderr.write_line(&msg);
                return 2;
            }
        }
    }
    if key_specs.is_empty() {
        key_specs.push(global_spec);
    }
    for spec in &key_specs {
        let kinds = [(spec.human, 'h'), (spec.numeric, 'n'), (spec.version, 'V')];
        let kinds: String = kinds.iter().filter(|(on, _)| *on).map(|(_, c)| *c).collect();
        if kinds.len() > 1 {
            let _ = stderr.write_line(&format!("sort: options '-{kinds}' are incompatible"));
            return 2;
        }
    }

    let files = parsed.into_positionals();
    let lines = match read_text_inputs_with_eol(&files, cwd, ctx, &stdin, "sort", stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };

    let mut items: Vec<SortItem> = lines
        .into_iter()
        .map(|(line, eol)| {
            let keys = key_specs
                .iter()
                .map(|&spec| {
                    let (start, end) = sort_key_span(&line, spec, field_sep);
                    let key_slice = number_text(&line, start, end);
                    let (mut num, mut unit) = (0.0, 0);
                    if spec.human || spec.numeric {
                        let (value, _, after) = leading_number(key_slice);
                        num = value;
                        unit = if spec.human { human_unit(value, after) } else { 0 };
                    }
                    SortKeyVal { start, end, num, unit }
                })
                .collect();
            SortItem { line, eol, keys }
        })
        .collect();

    items.sort_by(|a, b| {
        for ((&spec, &ka), &kb) in key_specs.iter().zip(&a.keys).zip(&b.keys) {
            let ord = compare_key_val(&a.line, &b.line, ka, kb, spec);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        if stable {
            return std::cmp::Ordering::Equal;
        }
        let tie = a.line.cmp(&b.line);
        if global_spec.reverse {
            tie.reverse()
        } else {
            tie
        }
    });

    if unique {
        items.dedup_by(|a, b| {
            let keys = key_specs.iter().zip(&a.keys).zip(&b.keys);
            keys.map(|((&spec, &ka), &kb)| compare_key_val(&a.line, &b.line, ka, kb, spec))
                .all(|order| order.is_eq())
        });
    }

    if !items.is_empty() {
        let mut out = String::with_capacity(
            items
                .iter()
                .map(|item| item.line.len() + item.eol.len())
                .sum(),
        );
        for item in &items {
            out.push_str(&item.line);
            out.push_str(item.eol);
        }
        let _ = stdout.write_all(out.as_bytes());
    }
    0
}

// ============================================================================
// Built-in: `uniq`
// ============================================================================

pub(super) const UNIQ_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("count", Some('c'), Some("count")),
    FlagSpec::flag("repeated", Some('d'), Some("repeated")),
    FlagSpec::flag("unique", Some('u'), Some("unique")),
    FlagSpec::flag("ignore_case", Some('i'), Some("ignore-case")),
];

pub(super) struct UniqCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for UniqCommand {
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
                run_uniq_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(super) fn run_uniq_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("uniq", UNIQ_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => {
            let _ = stderr.write_line(&msg);
            return 2;
        }
    };
    let show_count = parsed.has("count");
    let only_dups = parsed.has("repeated");
    let only_unique = parsed.has("unique");
    let ignore_case = parsed.has("ignore_case");
    let files = parsed.into_positionals();
    if files.len() > 2 {
        let _ = stderr.write_line(&format!("uniq: extra operand '{}'", files[2]));
        return 2;
    }

    let input_files: Vec<String> = files.iter().take(1).cloned().collect();
    let output_file = files.get(1).filter(|s| s.as_str() != "-").cloned();
    let lines = match read_text_inputs_with_eol(&input_files, cwd, ctx, &stdin, "uniq", stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };

    // Each group keeps the line ending of its first record.
    let mut groups: Vec<(String, &'static str, usize)> = Vec::new();
    for (line, eol) in lines {
        let same = groups.last().is_some_and(|(prev, _, _)| {
            if ignore_case {
                prev.eq_ignore_ascii_case(&line)
            } else {
                prev == &line
            }
        });
        if same {
            if let Some(last) = groups.last_mut() {
                last.2 += 1;
            }
        } else {
            groups.push((line, eol, 1));
        }
    }

    let mut out = String::new();
    for (line, eol, count) in groups {
        if only_dups && count < 2 {
            continue;
        }
        if only_unique && count > 1 {
            continue;
        }
        if show_count {
            out.push_str(&format!("{count:>7} {line}{eol}"));
        } else {
            out.push_str(&line);
            out.push_str(eol);
        }
    }
    if let Some(out_raw) = output_file {
        if is_null_device(&out_raw) {
            return 0;
        }
        if raw_implies_dir_target(&out_raw) {
            let _ = stderr.write_line(&format!("uniq: {out_raw}: Is a directory"));
            return 2;
        }
        let resolved = match ctx.resolve_path(cwd, &out_raw, PathAccess::Write) {
            Ok(p) => p,
            Err(msg) => {
                let _ = stderr.write_line(&msg);
                return 1;
            }
        };
        if let Err(e) = validate_safe_write_path_components(&resolved, false) {
            let _ = stderr.write_line(&format!("uniq: {out_raw}: {e}"));
            return 2;
        }
        // #82: `uniq f f` rewrites its own input. The input was decoded (possibly
        // lossily), so re-encode in the source encoding and refuse a lossy round
        // trip instead of silently writing U+FFFD over raw bytes. Line endings
        // are already the source's own (per record), so they are written as-is.
        let in_place_src = input_files
            .first()
            .filter(|f| f.as_str() != "-" && !is_null_device(f))
            .and_then(|f| ctx.resolve_path(cwd, f, PathAccess::Read).ok())
            .filter(|src| uniq_same_file(src, &resolved));
        let encoded: std::borrow::Cow<'_, [u8]> = match in_place_src {
            Some(src) => {
                let raw_bytes = match std::fs::read(&src) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = stderr.write_line(&format!("uniq: {out_raw}: {e}"));
                        return 2;
                    }
                };
                let (decoded, src_enc) = crate::encoding::decode_bytes_smart_with_encoding(
                    &raw_bytes,
                    ctx.fallback_preference(),
                    true,
                );
                if let Err(msg) =
                    crate::encoding::verify_lossless_source_roundtrip(&raw_bytes, &decoded, src_enc)
                {
                    let _ = stderr.write_line(&format!("uniq: {out_raw}: {msg}"));
                    return 2;
                }
                match crate::encoding::encode_text_for_source(&out, src_enc) {
                    Ok(b) => std::borrow::Cow::Owned(b),
                    Err(msg) => {
                        let _ = stderr.write_line(&format!("uniq: {out_raw}: {msg}"));
                        return 2;
                    }
                }
            }
            None => std::borrow::Cow::Borrowed(out.as_bytes()),
        };
        if let Err(e) = write_atomic_safe(&resolved, &encoded, ctx.root.as_deref(), true) {
            let _ = stderr.write_line(&format!("uniq: {out_raw}: {e}"));
            return if e.kind() == std::io::ErrorKind::PermissionDenied { 1 } else { 2 };
        }
    } else if !out.is_empty() {
        let _ = stdout.write_all(out.as_bytes());
    }
    0
}

/// True when `a` and `b` name the same file (lexically, or after canonicalizing
/// existing paths, so `./f` / `F` / `sub/../f` all match).
fn uniq_same_file(a: &Path, b: &Path) -> bool {
    if paths_equal_ci(a, b) {
        return true;
    }
    match (canonicalize_clean(a), canonicalize_clean(b)) {
        (Ok(ca), Ok(cb)) => paths_equal_ci(&ca, &cb),
        _ => false,
    }
}

// ============================================================================
// Built-in: `sed` (line/range print, deletion, regex s/// substitution)
// ============================================================================

pub(super) const SED_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("quiet", Some('n'), Some("quiet")).with_aliases(&["silent"]),
    FlagSpec::flag("extended", Some('E'), Some("regexp-extended")),
    FlagSpec::flag("extended", Some('r'), None),
    FlagSpec::opt_str("in_place", Some('i'), Some("in-place")),
    FlagSpec::str("expression", Some('e'), Some("expression")),
];

pub(super) struct SedCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for SedCommand {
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
                run_sed_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

#[derive(Clone)]
enum SedEndpoint {
    Line(usize),
    Last,
    Regex(grep_regex::RegexMatcher),
}

impl SedEndpoint {
    fn matches(&self, lnum: usize, total_lines: usize, line: &str) -> bool {
        match self {
            Self::Line(n) => lnum == *n,
            Self::Last => lnum == total_lines,
            Self::Regex(m) => m.is_match(line.as_bytes()).unwrap_or(false),
        }
    }

    fn matches_end(&self, lnum: usize, total_lines: usize, line: &str) -> bool {
        match self {
            Self::Line(n) => lnum >= *n,
            Self::Last => lnum == total_lines,
            Self::Regex(m) => m.is_match(line.as_bytes()).unwrap_or(false),
        }
    }
}

enum SedAddr {
    All,
    Single(SedEndpoint),
    LineRange(usize, Option<usize>),
    Span(SedEndpoint, SedEndpoint),
    /// `0,/re/`: a range that is already open, so `re` may end it on line 1.
    FromStart(SedEndpoint),
}

impl SedAddr {
    fn matches(&self, lnum: usize, total_lines: usize, line: &str, active: &mut bool) -> bool {
        match self {
            Self::All => true,
            Self::Single(ep) => ep.matches(lnum, total_lines, line),
            // A second number that is not after the first selects the first line only.
            Self::LineRange(start, end) => {
                lnum == *start || (lnum > *start && end.map(|e| lnum <= e).unwrap_or(true))
            }
            // Here `active` records that the range has ended.
            Self::FromStart(end_ep) => {
                if *active {
                    return false;
                }
                *active = end_ep.matches(lnum, total_lines, line);
                true
            }
            Self::Span(start_ep, end_ep) => {
                if !*active {
                    if start_ep.matches(lnum, total_lines, line) {
                        // POSIX: numeric end <= current line ends immediately; regex end starts checking on next line.
                        let end_now = matches!(end_ep, SedEndpoint::Line(n) if lnum >= *n)
                            || (matches!(end_ep, SedEndpoint::Last) && lnum == total_lines);
                        *active = !end_now;
                        true
                    } else {
                        false
                    }
                } else {
                    if end_ep.matches_end(lnum, total_lines, line) {
                        *active = false;
                    }
                    true
                }
            }
        }
    }
}

impl SedAddr {
    /// Whether it matters which line is the last one.
    fn needs_last_line(&self) -> bool {
        let last = |ep: &SedEndpoint| matches!(ep, SedEndpoint::Last);
        match self {
            Self::All => false,
            Self::Single(ep) | Self::FromStart(ep) => last(ep),
            Self::LineRange(_, end) => end.is_none(),
            Self::Span(start, end) => last(start) || last(end),
        }
    }
}

enum SedAction {
    Print,
    Delete,
    Quit,
    /// `i`, `a` and `c`: text written before, after or in place of a line.
    Insert(String),
    Append(String),
    Change(String),
    Sub {
        matcher: grep_regex::RegexMatcher,
        repl: Vec<SedPiece>,
        global: bool,
        nth: Option<usize>,
        print_on_match: bool,
    },
}

struct SedRule {
    addr: SedAddr,
    negate: bool,
    action: SedAction,
}

/// How a backslash inside a bracket expression (`[...]`) behaves.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum RegexClassMode {
    /// GNU `sed`: inside `[...]` a backslash is an ordinary member character
    /// (so `[\]` is a complete class matching `\`), except for the GNU bracket
    /// escapes `\n \t \r \f \v \a \xHH \oNNN \dNNN \cX`, which the final
    /// lowering step turns into Rust-regex escapes.
    #[default]
    SedGnuBrackets,
    /// `awk` (and Rust-regex-like dialects): a backslash inside `[...]` escapes
    /// the next character, so `\]` never closes the class.
    // Constructed by the `awk` regex tokenizer in `builtins_text.rs`.
    #[allow(dead_code)]
    AwkEscapeBackslash,
}

/// Shared POSIX bracket-expression (`[...]`, `[]...]`, `[^]...]`, `[:...:]`, `[....]`, `[=..=]`)
/// state machine used by `sed` address/substitution scanners, BRE->ERE conversion, and `awk` regex
/// tokenization so delimiters like `/` inside `[...]` never terminate regex literals prematurely.
///
/// Scanners feed every ordinary character through [`RegexClassState::step`]. When
/// [`RegexClassState::backslash_escapes_next`] is true, a `\` plus the following character is one
/// escaped unit: the scanner consumes both and calls [`RegexClassState::step_escape`]. Otherwise
/// (GNU `sed` inside `[...]`) the `\` is an ordinary member and is fed through `step` like any
/// other character, leaving the next character to be scanned normally (so `]` still closes).
#[derive(Clone, Copy, Default)]
pub(crate) struct RegexClassState {
    in_class: bool,
    at_start: bool,
    after_caret: bool,
    posix_inner: Option<char>,
    posix_closing: bool,
    mode: RegexClassMode,
}

impl RegexClassState {
    pub(crate) fn new(mode: RegexClassMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    #[inline]
    pub(crate) fn in_class(&self) -> bool {
        self.in_class
    }

    /// True when a `\` at the current position starts a two-character escape
    /// unit (always outside `[...]`; inside only in `AwkEscapeBackslash` mode).
    #[inline]
    pub(crate) fn backslash_escapes_next(&self) -> bool {
        !self.in_class || self.mode == RegexClassMode::AwkEscapeBackslash
    }

    /// Records that a multi-character escape unit (`\` + its operand, or a GNU
    /// bracket escape such as `\t` / `\x41`) was consumed as one atom. Outside
    /// `[...]` an escaped `[` never opens a class, so this is a no-op; inside it
    /// the unit is an ordinary member and can never close the class.
    pub(crate) fn step_escape(&mut self) {
        if !self.in_class {
            return;
        }
        self.at_start = false;
        self.after_caret = false;
        if self.posix_inner.is_some() {
            self.posix_closing = false;
        }
    }

    pub(crate) fn step(&mut self, ch: char, next: Option<char>) {
        if !self.in_class {
            if ch == '[' {
                self.in_class = true;
                self.at_start = true;
                self.after_caret = false;
                self.posix_inner = None;
                self.posix_closing = false;
            }
            return;
        }
        if let Some(marker) = self.posix_inner {
            if self.posix_closing && ch == ']' {
                self.posix_inner = None;
                self.posix_closing = false;
            } else {
                self.posix_closing = ch == marker;
            }
            self.at_start = false;
            self.after_caret = false;
            return;
        }
        if self.at_start {
            if ch == '^' {
                self.at_start = false;
                self.after_caret = true;
                return;
            }
            self.at_start = false;
            if ch == ']' {
                return;
            }
            if ch == '[' && matches!(next, Some(':' | '.' | '=')) {
                self.posix_inner = next;
                self.posix_closing = false;
            }
            return;
        }
        if self.after_caret {
            self.after_caret = false;
            if ch == ']' {
                return;
            }
            if ch == '[' && matches!(next, Some(':' | '.' | '=')) {
                self.posix_inner = next;
                self.posix_closing = false;
            }
            return;
        }
        if ch == '[' && matches!(next, Some(':' | '.' | '=')) {
            self.posix_inner = next;
            self.posix_closing = false;
        } else if ch == ']' {
            self.in_class = false;
        }
    }
}

fn parse_sed_regex_addr<'a>(
    s: &'a str,
    extended: bool,
    last_regex: &mut SedLastRegex,
) -> Result<(grep_regex::RegexMatcher, &'a str), String> {
    let rest_after_slash = s
        .strip_prefix('/')
        .ok_or_else(|| "sed: expected '/' for regex address".to_string())?;
    let mut pat = String::new();
    let mut chars = rest_after_slash.char_indices().peekable();
    let mut end_idx = None;
    let mut class_state = RegexClassState::new(RegexClassMode::SedGnuBrackets);
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            let next_ch = chars.peek().map(|&(_, c)| c);
            if next_ch == Some('/') {
                // GNU `match_slash`: `\/` is the delimiter itself, inside or outside `[...]`.
                chars.next();
                class_state.step('/', chars.peek().map(|&(_, c)| c));
                pat.push('/');
            } else if class_state.backslash_escapes_next() {
                pat.push('\\');
                if let Some((_, n)) = chars.next() {
                    pat.push(n);
                }
                class_state.step_escape();
            } else {
                // GNU bracket: `\` is a literal member; the next char is scanned normally.
                class_state.step('\\', next_ch);
                pat.push('\\');
            }
        } else if ch == '/' && !class_state.in_class() {
            end_idx = Some(idx + 1);
            break;
        } else {
            let next_ch = chars.peek().map(|&(_, c)| c);
            class_state.step(ch, next_ch);
            pat.push(ch);
        }
    }
    let end = end_idx.ok_or("sed: unterminated regex address")?;
    let matcher = build_sed_regex(&last_regex.resolve(pat)?, extended, false, false)?;
    Ok((matcher, rest_after_slash[end..].trim_start()))
}

fn parse_sed_endpoint<'a>(
    s: &'a str,
    extended: bool,
    last_regex: &mut SedLastRegex,
) -> Result<Option<(SedEndpoint, &'a str)>, String> {
    let trimmed = s.trim_start();
    if trimmed.starts_with('/') {
        let (m, rest) = parse_sed_regex_addr(trimmed, extended, last_regex)?;
        return Ok(Some((SedEndpoint::Regex(m), rest)));
    }
    if let Some(rest) = trimmed.strip_prefix('$') {
        return Ok(Some((SedEndpoint::Last, rest.trim_start())));
    }
    let num_end = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    if num_end > 0 {
        let n: usize = trimmed[..num_end]
            .parse()
            .map_err(|_| "sed: invalid line number".to_string())?;
        return Ok(Some((SedEndpoint::Line(n), trimmed[num_end..].trim_start())));
    }
    Ok(None)
}

fn parse_sed_addr_prefix<'a>(
    s: &'a str,
    extended: bool,
    last_regex: &mut SedLastRegex,
) -> Result<(SedAddr, &'a str), String> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return Err("empty sed command".to_string());
    }
    let Some((first_ep, rest)) = parse_sed_endpoint(trimmed, extended, last_regex)? else {
        return Ok((SedAddr::All, trimmed));
    };
    if let Some(after_comma) = rest.strip_prefix(',') {
        let Some((second_ep, rem)) = parse_sed_endpoint(after_comma, extended, last_regex)? else {
            return Err("sed: invalid range end".to_string());
        };
        let zero = |ep: &SedEndpoint| matches!(ep, SedEndpoint::Line(0));
        if zero(&second_ep) || (zero(&first_ep) && !matches!(second_ep, SedEndpoint::Regex(_))) {
            return Err("sed: invalid usage of line address 0".to_string());
        }
        let addr = match (first_ep, second_ep) {
            (SedEndpoint::Line(0), b) => SedAddr::FromStart(b),
            (SedEndpoint::Line(a), SedEndpoint::Line(b)) => SedAddr::LineRange(a, Some(b)),
            (SedEndpoint::Line(a), SedEndpoint::Last) => SedAddr::LineRange(a, None),
            (a, b) => SedAddr::Span(a, b),
        };
        return Ok((addr, rem));
    }
    if matches!(first_ep, SedEndpoint::Line(0)) {
        return Err("sed: invalid usage of line address 0".to_string());
    }
    Ok((SedAddr::Single(first_ep), rest))
}

fn parse_delimited_part(
    s: &str,
    delim: char,
    track_classes: bool,
) -> Result<(String, &str), String> {
    let mut out = String::new();
    let mut chars = s.char_indices().peekable();
    let mut class_state = RegexClassState::new(RegexClassMode::SedGnuBrackets);
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            let next_ch = chars.peek().map(|&(_, c)| c);
            if next_ch == Some(delim) {
                // GNU `match_slash`: `\<delim>` is the literal delimiter, inside or
                // outside `[...]` (so `s/[\/]/X/` is the class `[/]`).
                chars.next();
                if track_classes {
                    class_state.step(delim, chars.peek().map(|&(_, c)| c));
                }
                out.push(delim);
            } else if !track_classes || class_state.backslash_escapes_next() {
                out.push('\\');
                if let Some((_, n)) = chars.next() {
                    out.push(n);
                }
                if track_classes {
                    class_state.step_escape();
                }
            } else {
                // GNU bracket: `\` is a literal member; `]` after it still closes.
                class_state.step('\\', next_ch);
                out.push('\\');
            }
        } else if ch == delim && !(track_classes && class_state.in_class()) {
            return Ok((out, &s[idx + ch.len_utf8()..]));
        } else {
            if track_classes {
                let next_ch = chars.peek().map(|&(_, c)| c);
                class_state.step(ch, next_ch);
            }
            out.push(ch);
        }
    }
    Err(format!("sed: unterminated '{delim}' delimiter"))
}

fn bre_to_ere_parens(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len());
    let mut chars = pat.chars().peekable();
    let mut class_state = RegexClassState::new(RegexClassMode::SedGnuBrackets);
    while let Some(ch) = chars.next() {
        if ch == '\\' && !class_state.backslash_escapes_next() {
            // GNU bracket: literal member, never an escape of the next char.
            let next_ch = chars.peek().copied();
            class_state.step('\\', next_ch);
            out.push('\\');
        } else if ch == '\\' {
            match chars.next() {
                Some(esc @ ('(' | ')' | '{' | '}' | '+' | '?' | '|')) => out.push(esc),
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => out.push('\\'),
            }
            class_state.step_escape();
        } else if matches!(ch, '(' | ')' | '{' | '}' | '+' | '?' | '|') && !class_state.in_class() {
            out.push('\\');
            out.push(ch);
        } else {
            let next_ch = chars.peek().copied();
            class_state.step(ch, next_ch);
            out.push(ch);
        }
    }
    out
}

/// Converts a scanned `sed` pattern (delimiters already unescaped) into the Rust
/// regex that is compiled. This is the ONLY place bracket contents are lowered,
/// so a literal `\` inside `[...]` is doubled exactly once.
fn sed_pattern_to_rust_regex(pat: &str, extended: bool) -> String {
    if extended {
        lower_sed_bracket_escapes(pat)
    } else {
        lower_sed_bracket_escapes(&bre_to_ere_parens(pat))
    }
}

/// Decodes a GNU bracket escape (`rest` starts right after the `\`). Returns the
/// Rust-regex spelling and how many chars of `rest` it consumed, or `None` when
/// the backslash is a literal member (`[\]`, `[\.]`, `[\s]`, ...).
fn gnu_bracket_escape(rest: &[char]) -> Option<(String, usize)> {
    fn radix_run(rest: &[char], radix: u32, max: usize) -> Option<(u32, usize)> {
        let mut val = 0u32;
        let mut n = 0usize;
        while n < max {
            let Some(d) = rest.get(1 + n).and_then(|c| c.to_digit(radix)) else {
                break;
            };
            val = val * radix + d;
            n += 1;
        }
        (n > 0 && val <= 0xFF).then_some((val, n))
    }
    let code = |val: u32| format!("\\x{{{val:02X}}}");
    match rest.first()? {
        c @ ('n' | 't' | 'r' | 'f' | 'v' | 'a') => Some((format!("\\{c}"), 1)),
        'x' => radix_run(rest, 16, 2).map(|(v, n)| (code(v), 1 + n)),
        'o' => radix_run(rest, 8, 3).map(|(v, n)| (code(v), 1 + n)),
        'd' => radix_run(rest, 10, 3).map(|(v, n)| (code(v), 1 + n)),
        'c' => {
            let x = *rest.get(1)?;
            x.is_ascii()
                .then(|| (code(u32::from(x.to_ascii_uppercase() as u8 ^ 0x40)), 2))
        }
        _ => None,
    }
}

/// Lowers POSIX/GNU bracket expressions to Rust-regex class syntax: GNU bracket
/// escapes become Rust escapes, any other `\` becomes the literal `\\`, and
/// characters that Rust would read as nested-class or set operators (`[`, `&`,
/// `~`) are escaped. Everything outside `[...]` passes through unchanged.
fn lower_sed_bracket_escapes(pat: &str) -> String {
    let chars: Vec<char> = pat.chars().collect();
    let mut out = String::with_capacity(pat.len() + 4);
    let mut st = RegexClassState::new(RegexClassMode::SedGnuBrackets);
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        let next = chars.get(i + 1).copied();
        if ch == '\\' && st.backslash_escapes_next() {
            out.push('\\');
            if let Some(n) = next {
                out.push(n);
                i += 1;
            }
            i += 1;
            st.step_escape();
            continue;
        }
        if st.in_class() && st.posix_inner.is_none() {
            if ch == '\\' {
                if let Some((lowered, consumed)) = gnu_bracket_escape(&chars[i + 1..]) {
                    out.push_str(&lowered);
                    i += 1 + consumed;
                    st.step_escape();
                } else {
                    out.push_str("\\\\");
                    st.step('\\', next);
                    i += 1;
                }
                continue;
            }
            let opens_posix = ch == '[' && matches!(next, Some(':' | '.' | '='));
            if (ch == '[' && !opens_posix) || ch == '&' || ch == '~' {
                out.push('\\');
            }
        }
        st.step(ch, next);
        out.push(ch);
        i += 1;
    }
    out
}

/// Reads the text of `i`, `a` or `c`: `i text`, `i\text` or `i\` and the text on the next
/// line. A backslash at the end of a line continues the text. Returns what follows it.
fn parse_sed_text(cmd: char, src: &str) -> Result<(String, &str), String> {
    let blank = [' ', '\t'];
    let mut body = src.trim_start_matches(blank);
    if let Some(after) = body.strip_prefix('\\') {
        let line = after.trim_start_matches(blank);
        body = line.strip_prefix('\n').unwrap_or(after);
    }
    if body.is_empty() {
        return Err(format!("sed: expected \\ after '{cmd}'"));
    }
    let mut text = String::new();
    let mut chars = body.char_indices();
    while let Some((at, ch)) = chars.next() {
        match ch {
            '\n' => return Ok((text, &body[at + 1..])),
            '\\' => match chars.next() {
                Some((_, 'n')) => text.push('\n'),
                Some((_, 't')) => text.push('\t'),
                Some((_, 'r')) => text.push('\r'),
                Some((_, 'a')) => text.push('\x07'),
                Some((_, 'f')) => text.push('\x0c'),
                Some((_, 'v')) => text.push('\x0b'),
                Some((_, c @ ('c' | 'd' | 'o' | 'x'))) => {
                    return Err(format!("sed: unsupported escape \\{c} in the text of '{cmd}'"));
                }
                Some((_, next)) => text.push(next),
                // GNU sed then leaves the escapes before it as they are.
                None => return Err(format!("sed: unfinished text after '{cmd}'")),
            },
            _ => text.push(ch),
        }
    }
    Ok((text, ""))
}

/// Why the built-in cannot run this pattern exactly as GNU `sed` would: a construct the
/// translation to a Rust regex reads differently, or one whose longest-match rule it lacks.
pub(crate) fn sed_pattern_is_exact(
    pat: &str,
    extended: bool,
    substituting: bool,
) -> Result<(), String> {
    #[derive(PartialEq)]
    enum Prev {
        Start,
        Atom,
        Anchor,
        GroupEnd,
        Quantifier,
    }
    let refuse = |what: &str| {
        Err(format!(
            "sed: unsupported regex construct {what} in '{pat}'"
        ))
    };
    // Lines are matched without their CR, so `s/\r$//` would silently change nothing.
    if pat.contains("\\r") {
        return refuse("\\r");
    }
    let chars: Vec<char> = pat.chars().collect();
    let mut class = RegexClassState::new(RegexClassMode::SedGnuBrackets);
    let mut prev = Prev::Start;
    let mut alternation = false;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        let next = chars.get(i + 1).copied();
        if class.in_class() {
            if ch == '[' && matches!(next, Some('.' | '=')) && class.posix_inner.is_none() {
                return refuse("[. .] or [= =]");
            }
            class.step(ch, next);
            i += 1;
            continue;
        }
        // The operator this token stands for, with its length, in either dialect.
        let (op, len) = match (ch, next) {
            ('\\', Some(c @ ('(' | ')' | '|' | '+' | '?' | '{' | '}'))) => {
                (if extended { None } else { Some(c) }, 2)
            }
            (c @ ('(' | ')' | '|' | '+' | '?' | '{' | '}'), _) => {
                (if extended { Some(c) } else { None }, 1)
            }
            ('\\', Some(c)) => {
                match c {
                    'b' | 'B' | '<' | '>' => prev = Prev::Anchor,
                    'n' | 't' | 'f' | 'v' | 'a' | 'w' | 'W' | 's' | 'S' => prev = Prev::Atom,
                    '\'' | '`' => return refuse("\\' or \\`"),
                    c if c.is_ascii_punctuation() => prev = Prev::Atom,
                    _ => return refuse(&format!("\\{c}")),
                }
                i += 2;
                continue;
            }
            ('\\', None) => return refuse("trailing \\"),
            _ => (None, 1),
        };
        match op {
            Some('(') => prev = Prev::Start,
            Some('|') => {
                alternation = true;
                prev = Prev::Start;
            }
            Some(')') => prev = Prev::GroupEnd,
            Some('+' | '?') => {
                if prev != Prev::Atom {
                    return refuse("a repeated group, anchor or repetition");
                }
                prev = Prev::Quantifier;
            }
            Some('{') => {
                if prev != Prev::Atom {
                    return refuse("a repeated group, anchor or repetition");
                }
                let mut j = i + len;
                while chars
                    .get(j)
                    .is_some_and(|c| c.is_ascii_digit() || *c == ',')
                {
                    j += 1;
                }
                let close: &[char] = if extended { &['}'] } else { &['\\', '}'] };
                if j == i + len || !chars[j..].starts_with(close) {
                    return refuse("{");
                }
                prev = Prev::Quantifier;
                i = j + close.len();
                continue;
            }
            Some(_) => return refuse("a stray }"),
            None => match ch {
                '*' => {
                    if prev != Prev::Atom {
                        return refuse("* after a group, anchor, repetition or at the start");
                    }
                    prev = Prev::Quantifier;
                }
                '^' => {
                    if !extended && prev != Prev::Start {
                        return refuse("a literal ^");
                    }
                    prev = Prev::Anchor;
                }
                '$' => {
                    let rest: String = chars[i + 1..].iter().take(2).collect();
                    if !extended && !(rest.is_empty() || rest == "\\)" || rest == "\\|") {
                        return refuse("a literal $");
                    }
                    prev = Prev::Anchor;
                }
                '[' => {
                    class.step(ch, next);
                    prev = Prev::Atom;
                }
                _ => prev = Prev::Atom,
            },
        }
        i += len;
    }
    // GNU takes the longest alternative, a Rust regex the first that matches. They agree when
    // the alternatives are plain strings and none begins another.
    if alternation && substituting {
        let (open, close, bar) = if extended {
            ("(", ")", "|")
        } else {
            ("\\(", "\\)", "\\|")
        };
        let inner = pat
            .strip_prefix(open)
            .and_then(|p| p.strip_suffix(close))
            .unwrap_or(pat);
        let branches: Vec<&str> = inner.split(bar).collect();
        let plain = branches
            .iter()
            .all(|b| !b.is_empty() && !b.contains(|c| ".[]*\\^$+?(){}|".contains(c)));
        let prefixed = branches.iter().enumerate().any(|(i, a)| {
            branches
                .iter()
                .enumerate()
                .any(|(j, b)| i != j && b.starts_with(*a))
        });
        if !plain || prefixed {
            return refuse("an alternation that needs longest-match");
        }
    }
    Ok(())
}

/// The last regex of the script, which an empty `//` reuses. GNU means the last one *used* at
/// run time, so reuse is only exact while every earlier regex is the same.
#[derive(Default)]
struct SedLastRegex {
    pattern: Option<String>,
    mixed: bool,
}

impl SedLastRegex {
    fn resolve(&mut self, pat: String) -> Result<String, String> {
        if pat.is_empty() {
            return match &self.pattern {
                Some(last) if !self.mixed => Ok(last.clone()),
                _ => Err("sed: unsupported empty regex (no single previous expression)".into()),
            };
        }
        self.mixed |= self.pattern.as_ref().is_some_and(|last| *last != pat);
        self.pattern = Some(pat.clone());
        Ok(pat)
    }
}

fn build_sed_regex(
    pat: &str,
    extended: bool,
    case_insensitive: bool,
    substituting: bool,
) -> Result<grep_regex::RegexMatcher, String> {
    sed_pattern_is_exact(pat, extended, substituting)?;
    let lowered = sed_pattern_to_rust_regex(pat, extended);
    RegexMatcherBuilder::new()
        .case_insensitive(case_insensitive)
        // The pattern space may hold newlines, and `.` matches them.
        .dot_matches_new_line(true)
        .build(&lowered)
        .map_err(|e| format!("sed: unsupported regex '{pat}': {e}"))
}

#[derive(Clone, Copy)]
enum SedCase {
    Upper,
    Lower,
}

enum SedPiece {
    Text(String),
    Group(usize),
    /// `\U` / `\L`, until `\E`.
    Case(Option<SedCase>),
    /// `\u` / `\l`: the next character only.
    Next(SedCase),
}

fn parse_sed_replacement(
    repl: &str,
    groups: usize,
    end_of_command: usize,
) -> Result<Vec<SedPiece>, String> {
    let mut pieces = Vec::new();
    let mut text = String::new();
    let mut chars = repl.chars();
    while let Some(ch) = chars.next() {
        let piece = match ch {
            '&' => SedPiece::Group(0),
            '\\' => match chars.next() {
                Some(d @ '0'..='9') => {
                    let n = d as usize - '0' as usize;
                    if n >= groups {
                        return Err(format!(
                            "sed: -e expression #1, char {end_of_command}: invalid reference \\{n} on `s' command's RHS"
                        ));
                    }
                    SedPiece::Group(n)
                }
                Some('U') => SedPiece::Case(Some(SedCase::Upper)),
                Some('L') => SedPiece::Case(Some(SedCase::Lower)),
                Some('E') => SedPiece::Case(None),
                Some('u') => SedPiece::Next(SedCase::Upper),
                Some('l') => SedPiece::Next(SedCase::Lower),
                Some(c) => {
                    text.push(match c {
                        'n' => '\n',
                        't' => '\t',
                        'f' => '\x0c',
                        'v' => '\x0b',
                        'a' => '\x07',
                        '\n' => '\n',
                        c if c.is_ascii_punctuation() || c == ' ' => c,
                        c => {
                            return Err(format!("sed: unsupported escape \\{c} in the replacement"))
                        }
                    });
                    continue;
                }
                None => return Err("sed: unsupported trailing \\ in the replacement".into()),
            },
            c => {
                text.push(c);
                continue;
            }
        };
        if !text.is_empty() {
            pieces.push(SedPiece::Text(std::mem::take(&mut text)));
        }
        pieces.push(piece);
    }
    if !text.is_empty() {
        pieces.push(SedPiece::Text(text));
    }
    Ok(pieces)
}

fn sed_scripts_and_files(parsed: crate::args::ParsedArgs) -> (Vec<String>, Vec<String>) {
    let mut scripts: Vec<String> = parsed
        .strs("expression")
        .into_iter()
        .map(str::to_string)
        .collect();
    let bare_in_place = parsed.last_str("in_place") == Some("");
    let mut pos = parsed.into_positionals();
    // BSD `sed -i '' 's/a/b/' file` passes an empty string token as backup suffix after bare `-i`.
    if bare_in_place && pos.first().is_some_and(|s| s.is_empty()) {
        let min_needed = if scripts.is_empty() { 3 } else { 2 };
        if pos.len() >= min_needed {
            pos.remove(0);
        }
    }
    if scripts.is_empty() && !pos.is_empty() {
        scripts.push(pos.remove(0));
    }
    (scripts, pos)
}

/// Why `sed` cannot run these (already expanded) arguments exactly, if its script is the reason.
/// Checked before anything is read, so the real `sed` can take the whole command.
pub(super) fn sed_unsupported_reason(args: &[String]) -> Option<String> {
    let parsed = PosixArgParser::parse("sed", SED_FLAGS, args, ParseOptions::default()).ok()?;
    let extended = parsed.has("extended");
    let (scripts, _) = sed_scripts_and_files(parsed);
    if scripts.is_empty() {
        return None;
    }
    parse_sed_script(&scripts.join("\n"), extended).err()
}

/// Ends an argument that has a shell expansion in it, so its text is only known at run time.
pub(crate) const RUN_TIME_ARG: char = '\0';

/// Why `sed` cannot run these arguments, if its script is the reason.
pub(super) fn sed_script_error(args: &[String]) -> Option<String> {
    let parsed = PosixArgParser::parse("sed", SED_FLAGS, args, ParseOptions::default()).ok()?;
    let extended = parsed.has("extended");
    let (scripts, _) = sed_scripts_and_files(parsed);
    if scripts.iter().any(|s| s.ends_with(RUN_TIME_ARG)) {
        return None;
    }
    parse_sed_script(&scripts.join("\n"), extended).err()
}

/// Whether the script of these arguments can end `sed` before its input does.
pub(super) fn sed_quits(args: &[String]) -> bool {
    let Ok(parsed) = PosixArgParser::parse("sed", SED_FLAGS, args, ParseOptions::default()) else {
        return false;
    };
    let extended = parsed.has("extended");
    let (scripts, _) = sed_scripts_and_files(parsed);
    parse_sed_script(&scripts.join("\n"), extended)
        .is_ok_and(|rules| rules.iter().any(|r| matches!(r.action, SedAction::Quit)))
}

fn parse_sed_script(script: &str, extended: bool) -> Result<Vec<SedRule>, String> {
    let mut rules = Vec::new();
    let mut last_regex = SedLastRegex::default();
    let mut rem = script;
    loop {
        rem = rem.trim_start_matches([';', ' ', '\t', '\r', '\n']);
        if rem.is_empty() {
            return Ok(rules);
        }
        let (addr, mut cmd_rest) = parse_sed_addr_prefix(rem, extended, &mut last_regex)?;
        cmd_rest = cmd_rest.trim_start_matches([' ', '\t']);
        let negate = cmd_rest.starts_with('!');
        if negate {
            cmd_rest = cmd_rest[1..].trim_start_matches([' ', '\t']);
        }
        let Some(first) = cmd_rest.chars().next() else {
            return Err("sed: missing command after address".to_string());
        };
        // What may follow a command: blanks, then `;`, a newline or the end.
        let ends_here = |rest: &str| {
            let rest = rest.trim_start_matches([' ', '\t', '\r']);
            rest.is_empty() || rest.starts_with([';', '\n'])
        };
        let action = match first {
            'p' | 'd' | 'q' => {
                rem = &cmd_rest[1..];
                if !ends_here(rem) {
                    return Err(format!("sed: unsupported text after '{first}'"));
                }
                match first {
                    'p' => SedAction::Print,
                    'd' => SedAction::Delete,
                    _ => {
                        if !matches!(addr, SedAddr::All | SedAddr::Single(_)) || negate {
                            return Err("sed: unsupported address for 'q'".to_string());
                        }
                        SedAction::Quit
                    }
                }
            }
            's' => {
                let after_s = &cmd_rest[1..];
                let delim = after_s
                    .chars()
                    .next()
                    .ok_or("sed: missing delimiter after 's'")?;
                // An escaped delimiter that is also an operator reads differently in GNU sed.
                if delim.is_ascii_alphanumeric()
                    || matches!(delim, '\\' | '\n' | '&')
                    || (".*^$[]+?(){}|".contains(delim) && after_s.contains(&format!("\\{delim}")))
                {
                    return Err(format!("sed: unsupported s delimiter '{delim}'"));
                }
                let after_d1 = &after_s[delim.len_utf8()..];
                let (pat, after_pat) = parse_delimited_part(after_d1, delim, delim != '[')?;
                let (repl, after_repl) = parse_delimited_part(after_pat, delim, false)?;
                let flag_end = after_repl
                    .find(|c: char| !c.is_ascii_alphanumeric())
                    .unwrap_or(after_repl.len());
                let flags = &after_repl[..flag_end];
                rem = &after_repl[flag_end..];
                let mut global = false;
                let mut case_insensitive = false;
                let mut print_on_match = false;
                let mut nth_digits = String::new();
                let mut digits_closed = false;
                for f in flags.chars() {
                    if f.is_ascii_digit() {
                        if digits_closed {
                            return Err(format!(
                                "sed: multiple occurrence counts in s-flags '{flags}'"
                            ));
                        }
                        nth_digits.push(f);
                    } else {
                        if !nth_digits.is_empty() {
                            digits_closed = true;
                        }
                        match f {
                            'g' if !global => global = true,
                            'i' | 'I' => case_insensitive = true,
                            'p' if !print_on_match => print_on_match = true,
                            other => return Err(format!("sed: unsupported s-flag '{other}'")),
                        }
                    }
                }
                if !ends_here(rem) {
                    return Err("sed: unsupported text after the s command".to_string());
                }
                let nth = if nth_digits.is_empty() {
                    None
                } else {
                    let n: usize = nth_digits
                        .parse()
                        .map_err(|_| format!("sed: invalid occurrence count '{nth_digits}'"))?;
                    if n == 0 {
                        return Err("sed: occurrence count must be >= 1".to_string());
                    }
                    Some(n)
                };
                let pat = last_regex.resolve(pat)?;
                let matcher = build_sed_regex(&pat, extended, case_insensitive, true)?;
                let groups = matcher.capture_count();
                let end_of_command = script.len() - rem.len();
                SedAction::Sub {
                    matcher,
                    repl: parse_sed_replacement(&repl, groups, end_of_command)?,
                    global,
                    nth,
                    print_on_match,
                }
            }
            'i' | 'a' | 'c' => {
                if first == 'c' && (negate || matches!(addr, SedAddr::FromStart(_))) {
                    return Err("sed: unsupported address for 'c'".to_string());
                }
                // `a\` followed by blanks and text on the same line keeps the blanks.
                let body = cmd_rest[1..].trim_start_matches([' ', '\t']);
                if body.starts_with("\\ ") || body.starts_with("\\\t") {
                    return Err(format!("sed: unsupported blanks after '{first}\\'"));
                }
                let (text, rest) = parse_sed_text(first, &cmd_rest[1..])?;
                rem = rest;
                match first {
                    'i' => SedAction::Insert(text),
                    'a' => SedAction::Append(text),
                    _ => SedAction::Change(text),
                }
            }
            other => return Err(format!("sed: unsupported command '{other}'")),
        };
        rules.push(SedRule {
            addr,
            negate,
            action,
        });
    }
}

fn expand_sed_replacement(repl: &[SedPiece], bytes: &[u8], caps: &impl Captures) -> String {
    let mut out = String::new();
    let mut run: Option<SedCase> = None;
    let mut next: Option<SedCase> = None;
    let mut push = |text: &str, run: Option<SedCase>, next: &mut Option<SedCase>| {
        if run.is_none() && next.is_none() {
            out.push_str(text);
            return;
        }
        for ch in text.chars() {
            match next.take().or(run) {
                Some(SedCase::Upper) => out.extend(ch.to_uppercase()),
                Some(SedCase::Lower) => out.extend(ch.to_lowercase()),
                None => out.push(ch),
            }
        }
    };
    for piece in repl {
        match piece {
            SedPiece::Text(text) => push(text, run, &mut next),
            SedPiece::Group(n) => {
                if let Some(m) = caps.get(*n) {
                    push(
                        &String::from_utf8_lossy(&bytes[m.start()..m.end()]),
                        run,
                        &mut next,
                    );
                }
            }
            SedPiece::Case(case) => {
                run = *case;
                next = None;
            }
            SedPiece::Next(case) => next = Some(*case),
        }
    }
    out
}

fn apply_sed_sub(
    line: &str,
    matcher: &grep_regex::RegexMatcher,
    caps: &mut grep_regex::RegexCaptures,
    repl: &[SedPiece],
    global: bool,
    nth: Option<usize>,
) -> (String, bool) {
    let mut out = Vec::with_capacity(line.len());
    let mut last_end = 0usize;
    let mut matched = false;
    let mut occurrence = 0usize;
    let bytes = line.as_bytes();

    let _ = matcher.captures_iter(bytes, caps, |c| {
        let Some(full) = c.get(0) else {
            return false;
        };
        if full.start() < last_end || full.end() > bytes.len() {
            return false;
        }
        occurrence += 1;
        let should_replace = match nth {
            Some(n) if global => occurrence >= n,
            Some(n) => occurrence == n,
            None => true,
        };
        if should_replace {
            matched = true;
            out.extend_from_slice(&bytes[last_end..full.start()]);
            out.extend_from_slice(expand_sed_replacement(repl, bytes, c).as_bytes());
            last_end = full.end();
            global
        } else {
            true
        }
    });

    if !matched {
        return (line.to_string(), false);
    }
    out.extend_from_slice(&bytes[last_end..]);
    (String::from_utf8_lossy(&out).into_owned(), true)
}

pub(super) fn run_sed_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("sed", SED_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => {
            let _ = stderr.write_line(&msg);
            return 2;
        }
    };
    let suppress_default = parsed.has("quiet");
    let extended = parsed.has("extended");
    let in_place = parsed.last_str("in_place").map(str::to_string);
    let (scripts, files) = sed_scripts_and_files(parsed);

    if scripts.is_empty() {
        let _ = stderr.write_line("sed: missing script");
        return 2;
    }

    // The whole script is checked before any file is read or written.
    let rules = match parse_sed_script(&scripts.join("\n"), extended) {
        Ok(rules) => rules,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return if e.starts_with("sed: -e expression") { 1 } else { 2 };
        }
    };

    // Returns the output, and the line and the rule at which `q` ended the whole run.
    // Each line comes with whether it ended in a line ending. One that did not is printed
    // without, and gets it only when more output follows.
    // With `more` input to come, no line is the last one.
    let apply_lines = |lines: Vec<(String, bool)>, eol: &str, more: bool| -> (String, Option<(usize, usize)>) {
        let total = if more { usize::MAX } else { lines.len() };
        let mut out = String::new();
        let mut owes_eol = false;
        let mut emit = |out: &mut String, text: &str, terminated: bool| {
            if owes_eol {
                out.push_str(eol);
            }
            out.push_str(text);
            if terminated {
                out.push_str(eol);
            }
            owes_eol = !terminated;
        };
        let mut range_active = vec![false; rules.len()];
        let mut rule_caps: Vec<Option<grep_regex::RegexCaptures>> = rules
            .iter()
            .map(|r| match &r.action {
                SedAction::Sub { matcher, .. } => matcher.new_captures().ok(),
                _ => None,
            })
            .collect();
        let mut quit = None;
        for (idx, (raw_line, terminated)) in lines.into_iter().enumerate() {
            let lnum = idx + 1;
            let mut line = raw_line;
            let mut deleted = false;
            let mut appended: Vec<&str> = Vec::new();
            for (rule_idx, rule) in rules.iter().enumerate() {
                if rule
                    .addr
                    .matches(lnum, total, &line, &mut range_active[rule_idx])
                    == rule.negate
                {
                    continue;
                }
                match &rule.action {
                    SedAction::Print => {
                        emit(&mut out, &line, terminated);
                    }
                    SedAction::Delete => {
                        deleted = true;
                        break;
                    }
                    SedAction::Quit => {
                        quit = Some((lnum, rule_idx));
                        break;
                    }
                    SedAction::Insert(text) => {
                        emit(&mut out, text, true);
                    }
                    SedAction::Append(text) => {
                        appended.push(text);
                    }
                    SedAction::Change(text) => {
                        // A range is replaced once, at its last line.
                        let at_end = match &rule.addr {
                            SedAddr::LineRange(start, end) => {
                                end.map_or(total, |e| e.max(*start)) == lnum
                            }
                            SedAddr::Span(..) => !range_active[rule_idx],
                            SedAddr::All | SedAddr::Single(_) | SedAddr::FromStart(_) => true,
                        };
                        if at_end {
                            emit(&mut out, text, true);
                        }
                        deleted = true;
                        break;
                    }
                    SedAction::Sub {
                        matcher,
                        repl,
                        global,
                        nth,
                        print_on_match,
                    } => {
                        if let Some(caps) = rule_caps[rule_idx].as_mut() {
                            let (new_line, changed) =
                                apply_sed_sub(&line, matcher, caps, repl, *global, *nth);
                            line = new_line;
                            if changed && *print_on_match {
                                emit(&mut out, &line, terminated);
                            }
                        }
                    }
                }
            }
            if !deleted && !suppress_default {
                emit(&mut out, &line, terminated);
            }
            for text in appended {
                emit(&mut out, text, true);
            }
            if quit.is_some() {
                // `q` completes the last line even when nothing follows.
                emit(&mut out, "", false);
                break;
            }
        }
        (out, quit)
    };

    if let Some(backup_ext) = in_place {
        if files.is_empty() {
            let _ = stderr.write_line("sed: -i requires at least one file");
            return 2;
        }
        let mut code = 0;
        for f in &files {
            if is_null_device(f) {
                let _ = stderr.write_line(&format!("sed: couldn't edit {f}: not a regular file"));
                code = 2;
                continue;
            }
            if f.is_empty() {
                let _ = stderr.write_line("sed: can't read : No such file or directory");
                code = 2;
                continue;
            }
            if raw_implies_dir_target(f) {
                let _ = stderr.write_line(&format!("sed: {f}: Is a directory"));
                code = 2;
                continue;
            }
            let clean = match ctx.resolve_path(cwd, f, PathAccess::Write) {
                Ok(c) => c,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    code = 1;
                    continue;
                }
            };
            if let Err(e) = validate_safe_write_path_components(&clean, false) {
                let _ = stderr.write_line(&format!("sed: {f}: {e}"));
                code = 2;
                continue;
            }
            match std::fs::read(&clean) {
                Ok(raw_bytes) => {
                    let (decoded, src_enc) = crate::encoding::decode_bytes_smart_with_encoding(
                        &raw_bytes,
                        ctx.fallback_preference(),
                        true,
                    );
                    if let Err(msg) = crate::encoding::verify_lossless_source_roundtrip(
                        &raw_bytes,
                        &decoded,
                        src_enc,
                    ) {
                        let _ = stderr.write_line(&format!("sed: {f}: {msg}"));
                        code = 2;
                        continue;
                    }
                    let raw = decoded.text;
                    let eol = if raw.contains("\r\n") { "\r\n" } else { "\n" };
                    let lines = split_lines_with_eol(&raw)
                        .map(|(line, eol)| (line.to_string(), !eol.is_empty()))
                        .collect();
                    let (updated, quit) = apply_lines(lines, eol, false);
                    let encoded = match crate::encoding::encode_text_for_source(&updated, src_enc) {
                        Ok(b) => b,
                        Err(msg) => {
                            let _ = stderr.write_line(&format!("sed: {f}: {msg}"));
                            code = 2;
                            continue;
                        }
                    };
                    if !backup_ext.is_empty() {
                        let mut bak_os = clean.as_os_str().to_os_string();
                        bak_os.push(&backup_ext);
                        let bak_cand = PathBuf::from(bak_os);
                        let bak_path = match ctx.root {
                            Some(ref r) => {
                                match check_path_within_root_access(r, &bak_cand, PathAccess::Write) {
                                    Ok(b) => b,
                                    Err(msg) => {
                                        let _ = stderr.write_line(&msg);
                                        code = 1;
                                        continue;
                                    }
                                }
                            }
                            None => bak_cand,
                        };
                        if let Err(e) =
                            write_atomic_safe(&bak_path, &raw_bytes, ctx.root.as_deref(), true)
                        {
                            let _ = stderr.write_line(&format!("sed: {f}{backup_ext}: {e}"));
                            code = 2;
                            continue;
                        }
                    }
                    if let Err(e) =
                        write_atomic_safe(&clean, &encoded, ctx.root.as_deref(), true)
                    {
                        let _ = stderr.write_line(&format!("sed: {f}: {e}"));
                        code = if e.kind() == std::io::ErrorKind::PermissionDenied { 1 } else { 2 };
                    }
                    if quit.is_some() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = stderr.write_line(&format!("sed: {f}: {e}"));
                    code = 2;
                }
            }
        }
        return code;
    }

    let plain = |records: Vec<(String, &'static str, bool)>| {
        let lines = records.into_iter().map(|(line, _, ended)| (line, ended));
        lines.collect::<Vec<_>>()
    };
    let quits = rules.iter().any(|r| matches!(r.action, SedAction::Quit));
    let out = if files.is_empty() && quits {
        // With another encoding to fall back on, only ASCII reads the same whatever follows.
        let fallback = crate::encoding::fallback_encoding(ctx.fallback_preference());
        let decided = |data: &[u8]| {
            fallback.is_none_or(|page| page.is_ascii_compatible() && data.is_ascii())
        };
        let mut settled = None;
        let read = read_stdin_until(
            &stdin,
            ctx,
            LINE_RECORD,
            Some(|data: &[u8], lines: usize| {
                let data = &data[..lines];
                if !stands_alone(data, false) || !decided(data) {
                    return false;
                }
                let mut records = Vec::new();
                let invalid = push_records(&mut records, data, ctx);
                let seen = records.len();
                let (out, quit) = apply_lines(plain(records), "\n", true);
                // The newest line may turn out to be the last one, which counts for the rules
                // up to the one that quit.
                let done = quit.is_some_and(|(line, rule)| {
                    line < seen || !rules[..=rule].iter().any(|r| r.addr.needs_last_line())
                });
                if done {
                    ctx.record_lossy_replacements(invalid);
                    settled = Some(out);
                }
                done
            }),
        );
        let data = match read {
            Ok(data) => data,
            Err(e) => {
                let _ = stderr.write_line(&format!("sed: -: {e}"));
                return 2;
            }
        };
        settled.unwrap_or_else(|| {
            let mut records = Vec::new();
            ctx.record_lossy_replacements(push_records(&mut records, &data, ctx));
            apply_lines(plain(records), "\n", false).0
        })
    } else {
        match read_text_records(&files, cwd, ctx, &stdin, "sed", stderr) {
            Ok(records) => apply_lines(plain(records), "\n", false).0,
            Err(code) => return code,
        }
    };
    if !out.is_empty() {
        let _ = stdout.write_all(out.as_bytes());
    }
    0
}

// ============================================================================
// Built-in: `diff` (Myers linear-space unified diff)
// ============================================================================

pub(super) const DIFF_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("unified", Some('u'), Some("unified")),
    FlagSpec::flag("normal", None, Some("normal")),
    FlagSpec::flag("new_file", Some('N'), Some("new-file")),
    FlagSpec::flag("brief", Some('q'), Some("brief")),
    FlagSpec::flag("ignore_case", Some('i'), Some("ignore-case")),
    FlagSpec::flag("ignore_space_change", Some('b'), Some("ignore-space-change")),
    FlagSpec::flag("ignore_all_space", Some('w'), Some("ignore-all-space")),
    FlagSpec::flag("strip_trailing_cr", None, Some("strip-trailing-cr")),
    FlagSpec::usize_range("context", Some('U'), None, 0, usize::MAX),
];

pub(super) struct DiffCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for DiffCommand {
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
                run_diff_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

struct DiffFileLines {
    lines: Vec<String>,
    ends_with_newline: bool,
}

fn split_diff_lines(bytes: &[u8], ctx: &ExecCtx, strip_cr: bool) -> DiffFileLines {
    if bytes.is_empty() {
        return DiffFileLines {
            lines: Vec::new(),
            ends_with_newline: true,
        };
    }
    let decoded = crate::encoding::decode_bytes_smart(bytes, ctx.fallback_preference(), true);
    ctx.record_lossy_replacements(decoded.invalid_sequences);
    let text = decoded.text;
    let ends_with_newline = text.ends_with('\n');
    let mut lines: Vec<String> = text
        .split('\n')
        .map(|l| {
            if strip_cr {
                l.strip_suffix('\r').unwrap_or(l).to_string()
            } else {
                l.to_string()
            }
        })
        .collect();
    if ends_with_newline {
        lines.pop();
    }
    DiffFileLines {
        lines,
        ends_with_newline,
    }
}

fn adjust_ops_for_trailing_newline(
    ops: Vec<DiffOp>,
    a_len: usize,
    b_len: usize,
    a_nl: bool,
    b_nl: bool,
) -> Vec<DiffOp> {
    if a_nl == b_nl || a_len == 0 || b_len == 0 {
        return ops;
    }
    let mut out = Vec::with_capacity(ops.len() + 1);
    for op in ops {
        match op {
            DiffOp::Equal(ai, bi)
                if ((ai + 1 == a_len && !a_nl) || (bi + 1 == b_len && !b_nl))
                    && !(ai + 1 == a_len && !a_nl && bi + 1 == b_len && !b_nl) =>
            {
                out.push(DiffOp::Delete(ai));
                out.push(DiffOp::Insert(bi));
            }
            other => out.push(other),
        }
    }
    out
}

/// The format of `diff` without options, which scripts take apart (`diff a b | grep '^<'`).
fn format_normal(a: &DiffFileLines, b: &DiffFileLines, ops: &[DiffOp]) -> String {
    let mut out = String::new();
    let (mut a_pos, mut b_pos) = (0, 0);
    let is_equal = |op: &DiffOp| matches!(op, DiffOp::Equal(_, _));
    for group in ops.chunk_by(|x, y| is_equal(x) == is_equal(y)) {
        if is_equal(&group[0]) {
            a_pos += group.len();
            b_pos += group.len();
            continue;
        }
        let deleted = group.iter().filter(|op| matches!(op, DiffOp::Delete(_))).count();
        let inserted = group.len() - deleted;
        let range = |start: usize, count: usize| match count {
            0 => start.to_string(),
            1 => (start + 1).to_string(),
            _ => format!("{},{}", start + 1, start + count),
        };
        let kind = match (deleted, inserted) {
            (0, _) => 'a',
            (_, 0) => 'd',
            _ => 'c',
        };
        out.push_str(&format!("{}{kind}{}\n", range(a_pos, deleted), range(b_pos, inserted)));
        let show = |mark: char, file: &DiffFileLines, from: usize, count: usize| {
            let mut text = String::new();
            for (i, line) in file.lines.iter().enumerate().skip(from).take(count) {
                text.push_str(&format!("{mark} {line}\n"));
                if i + 1 == file.lines.len() && !file.ends_with_newline {
                    text.push_str("\\ No newline at end of file\n");
                }
            }
            text
        };
        out.push_str(&show('<', a, a_pos, deleted));
        if kind == 'c' {
            out.push_str("---\n");
        }
        out.push_str(&show('>', b, b_pos, inserted));
        a_pos += deleted;
        b_pos += inserted;
    }
    out
}

fn format_unified_hunks(
    a: &[String],
    b: &[String],
    a_nl: bool,
    b_nl: bool,
    ops: &[DiffOp],
    ctx: usize,
) -> String {
    let ctx = ctx.min(100_000);
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_, _))).then_some(idx))
        .collect();
    if change_indices.is_empty() {
        return String::new();
    }

    let mut groups: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(ctx);
        let end = idx.saturating_add(ctx).saturating_add(1).min(ops.len());
        if let Some(last) = groups.last_mut() {
            if start <= last.1 {
                last.1 = end;
                continue;
            }
        }
        groups.push((start, end));
    }

    let mut out = String::new();
    let mut cursor = 0usize;
    let mut a_pos = 0usize;
    let mut b_pos = 0usize;

    for (g_start, g_end) in groups {
        for op in &ops[cursor..g_start] {
            match *op {
                DiffOp::Equal(_, _) => {
                    a_pos += 1;
                    b_pos += 1;
                }
                DiffOp::Delete(_) => a_pos += 1,
                DiffOp::Insert(_) => b_pos += 1,
            }
        }
        let a_before = a_pos;
        let b_before = b_pos;

        let slice = &ops[g_start..g_end];
        let mut a_start = None;
        let mut b_start = None;
        let mut a_count = 0usize;
        let mut b_count = 0usize;
        for op in slice {
            match *op {
                DiffOp::Equal(ai, bi) => {
                    if a_start.is_none() {
                        a_start = Some(ai + 1);
                    }
                    if b_start.is_none() {
                        b_start = Some(bi + 1);
                    }
                    a_count += 1;
                    b_count += 1;
                }
                DiffOp::Delete(ai) => {
                    if a_start.is_none() {
                        a_start = Some(ai + 1);
                    }
                    a_count += 1;
                }
                DiffOp::Insert(bi) => {
                    if b_start.is_none() {
                        b_start = Some(bi + 1);
                    }
                    b_count += 1;
                }
            }
        }
        a_pos += a_count;
        b_pos += b_count;
        cursor = g_end;

        let sa = if a_count == 0 {
            a_before
        } else {
            a_start.unwrap_or(a_before + 1)
        };
        let sb = if b_count == 0 {
            b_before
        } else {
            b_start.unwrap_or(b_before + 1)
        };
        let range = |start: usize, count: usize| match count {
            1 => start.to_string(),
            _ => format!("{start},{count}"),
        };
        out.push_str(&format!("@@ -{} +{} @@\n", range(sa, a_count), range(sb, b_count)));
        for op in slice {
            match *op {
                DiffOp::Equal(ai, bi) => {
                    out.push_str(&format!(" {}\n", a[ai]));
                    if (ai + 1 == a.len() && !a_nl) || (bi + 1 == b.len() && !b_nl) {
                        out.push_str("\\ No newline at end of file\n");
                    }
                }
                DiffOp::Delete(ai) => {
                    out.push_str(&format!("-{}\n", a[ai]));
                    if ai + 1 == a.len() && !a_nl {
                        out.push_str("\\ No newline at end of file\n");
                    }
                }
                DiffOp::Insert(bi) => {
                    out.push_str(&format!("+{}\n", b[bi]));
                    if bi + 1 == b.len() && !b_nl {
                        out.push_str("\\ No newline at end of file\n");
                    }
                }
            }
        }
    }
    out
}

pub(super) fn run_diff_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("diff", DIFF_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => {
            let _ = stderr.write_line(&msg);
            return 2;
        }
    };
    let context_lines = parsed.last_usize("context").unwrap_or(3);
    let normal = parsed.has("normal") && !parsed.has("unified") && !parsed.has("context");
    let new_file = parsed.has("new_file");
    let brief = parsed.has("brief");
    let ignore_case = parsed.has("ignore_case");
    let ws_mode = if parsed.has("ignore_all_space") {
        diff::WhitespaceMode::IgnoreAllSpace
    } else if parsed.has("ignore_space_change") {
        diff::WhitespaceMode::IgnoreSpaceChange
    } else {
        diff::WhitespaceMode::Exact
    };
    let strip_cr = parsed.has("strip_trailing_cr") || ws_mode != diff::WhitespaceMode::Exact;
    let files = parsed.into_positionals();

    if files.len() != 2 {
        let _ = stderr.write_line("diff: expected 2 file arguments (usage: diff [-u] <file1> <file2>)");
        return 2;
    }

    if files[0] == "-" && files[1] == "-" {
        return 0;
    }

    let read_diff_bytes = |p: &str, stderr: &mut ShellPipeWriter| -> Result<Vec<u8>, i32> {
        if p == "-" {
            return read_stdin(&stdin, ctx, 0).map_err(|e| {
                let _ = stderr.write_line(&format!("diff: {p}: {e}"));
                2
            });
        }
        if is_null_device(p) {
            // `/dev/null` / `NUL` is a virtual empty file (`diff -u /dev/null new`).
            return Ok(Vec::new());
        }
        let full = match ctx.resolve_path(cwd, p, PathAccess::Read) {
            Ok(resolved) => resolved,
            Err(msg) => {
                let _ = stderr.write_line(&msg);
                return Err(1);
            }
        };
        match workspace_cache::global().read_file_verified(&full) {
            Ok(b) => Ok(b.to_vec()),
            Err(e) if new_file && e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => {
                let _ = stderr.write_line(&format!("diff: {p}: {e}"));
                Err(2)
            }
        }
    };

    let a_bytes = match read_diff_bytes(&files[0], stderr) {
        Ok(b) => b,
        Err(c) => return c,
    };
    let b_bytes = match read_diff_bytes(&files[1], stderr) {
        Ok(b) => b,
        Err(c) => return c,
    };

    let exact_bytes_mode =
        ws_mode == diff::WhitespaceMode::Exact && !ignore_case && !strip_cr;
    if exact_bytes_mode && a_bytes == b_bytes {
        return 0;
    }

    let a_file = split_diff_lines(&a_bytes, ctx, strip_cr);
    let b_file = split_diff_lines(&b_bytes, ctx, strip_cr);

    let raw_ops =
        diff::compute_diff_ops_with_mode(&a_file.lines, &b_file.lines, ignore_case, ws_mode);
    let ops = if ws_mode != diff::WhitespaceMode::Exact {
        raw_ops
    } else {
        adjust_ops_for_trailing_newline(
            raw_ops,
            a_file.lines.len(),
            b_file.lines.len(),
            a_file.ends_with_newline,
            b_file.ends_with_newline,
        )
    };
    let text_differs = ops.iter().any(|op| !matches!(op, DiffOp::Equal(_, _)));
    if !text_differs {
        if exact_bytes_mode && a_bytes != b_bytes {
            let msg = if brief {
                format!("Files {} and {} differ", files[0], files[1])
            } else {
                format!("Binary files {} and {} differ", files[0], files[1])
            };
            let _ = stdout.write_line(&msg);
            return 1;
        }
        return 0;
    }

    if brief {
        let _ = stdout.write_line(&format!("Files {} and {} differ", files[0], files[1]));
        return 1;
    }

    if normal {
        let _ = stdout.write_all(format_normal(&a_file, &b_file, &ops).as_bytes());
        return 1;
    }
    let mut out = format!("--- {}\n+++ {}\n", files[0], files[1]);
    out.push_str(&format_unified_hunks(
        &a_file.lines,
        &b_file.lines,
        a_file.ends_with_newline,
        b_file.ends_with_newline,
        &ops,
        context_lines,
    ));
    let _ = stdout.write_all(out.as_bytes());
    1
}

pub(super) enum DiffVirtualArg {
    Arg(String),
    Virtual(Vec<u8>),
}

/// Runs `diff` with virtual in-memory byte operands (used for `diff <(cmd1) <(cmd2)` process
/// substitution without creating temporary files or string sentinels, preserving trailing-LF
/// and exit 0/1/2 parity).
pub(super) fn run_diff_with_virtual_bytes(
    args: &[DiffVirtualArg],
    cwd: &Path,
    ctx: &ExecCtx,
) -> (i32, Vec<u8>, Vec<u8>) {
    enum DiffOperand<'a> {
        File(&'a str),
        Virtual(&'a [u8]),
    }

    let mut flag_args: Vec<String> = Vec::new();
    let mut operands: Vec<DiffOperand<'_>> = Vec::new();
    let mut after_dd = false;
    let mut expect_context_val = false;

    for item in args {
        if expect_context_val {
            match item {
                DiffVirtualArg::Arg(s) => {
                    flag_args.push(s.clone());
                    expect_context_val = false;
                }
                DiffVirtualArg::Virtual(_) => {
                    return (
                        2,
                        Vec::new(),
                        b"diff: option '-U' requires an integer argument\n".to_vec(),
                    );
                }
            }
            continue;
        }
        match item {
            DiffVirtualArg::Virtual(bytes) => {
                operands.push(DiffOperand::Virtual(bytes.as_slice()));
            }
            DiffVirtualArg::Arg(s) => {
                if !after_dd && s == "--" {
                    after_dd = true;
                    continue;
                }
                if !after_dd && s.starts_with('-') && s.len() > 1 {
                    flag_args.push(s.clone());
                    if !s.starts_with("--") {
                        // In a short-flag cluster like `-U` or `-uU`, a trailing `'U'` (not
                        // already preceded by `'U'` with an attached value) expects the next arg.
                        if let Some(u_pos) = s[1..].find('U') {
                            if u_pos + 2 == s.len() {
                                expect_context_val = true;
                            }
                        }
                    }
                } else {
                    operands.push(DiffOperand::File(s.as_str()));
                }
            }
        }
    }

    let parsed = match PosixArgParser::parse("diff", DIFF_FLAGS, &flag_args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (2, Vec::new(), format!("{msg}\n").into_bytes()),
    };
    let context_lines = parsed.last_usize("context").unwrap_or(3);
    let normal = parsed.has("normal") && !parsed.has("unified") && !parsed.has("context");
    let new_file = parsed.has("new_file");
    let brief = parsed.has("brief");
    let ignore_case = parsed.has("ignore_case");
    let ws_mode = if parsed.has("ignore_all_space") {
        diff::WhitespaceMode::IgnoreAllSpace
    } else if parsed.has("ignore_space_change") {
        diff::WhitespaceMode::IgnoreSpaceChange
    } else {
        diff::WhitespaceMode::Exact
    };
    let strip_cr = parsed.has("strip_trailing_cr") || ws_mode != diff::WhitespaceMode::Exact;
    if operands.len() != 2 {
        return (
            2,
            Vec::new(),
            b"diff: expected 2 file arguments (usage: diff [-u] <file1> <file2>)\n".to_vec(),
        );
    }

    let read_operand_bytes = |op: &DiffOperand<'_>| -> Result<Vec<u8>, (i32, Vec<u8>)> {
        match op {
            DiffOperand::Virtual(bytes) => Ok(bytes.to_vec()),
            DiffOperand::File(p) if super::fence::is_null_device(p) => Ok(Vec::new()),
            DiffOperand::File(p) => {
                let full = match ctx.resolve_path(cwd, p, PathAccess::Read) {
                    Ok(resolved) => resolved,
                    Err(msg) => return Err((1, format!("{msg}\n").into_bytes())),
                };
                match workspace_cache::global().read_file_verified(&full) {
                    Ok(b) => Ok(b.to_vec()),
                    Err(e) if new_file && e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
                    Err(e) => Err((2, format!("diff: {p}: {e}\n").into_bytes())),
                }
            }
        }
    };

    let a_bytes = match read_operand_bytes(&operands[0]) {
        Ok(b) => b,
        Err((c, e)) => return (c, Vec::new(), e),
    };
    let b_bytes = match read_operand_bytes(&operands[1]) {
        Ok(b) => b,
        Err((c, e)) => return (c, Vec::new(), e),
    };

    let exact_bytes_mode =
        ws_mode == diff::WhitespaceMode::Exact && !ignore_case && !strip_cr;
    if exact_bytes_mode && a_bytes == b_bytes {
        return (0, Vec::new(), Vec::new());
    }

    let a_file = split_diff_lines(&a_bytes, ctx, strip_cr);
    let b_file = split_diff_lines(&b_bytes, ctx, strip_cr);

    let raw_ops =
        diff::compute_diff_ops_with_mode(&a_file.lines, &b_file.lines, ignore_case, ws_mode);
    let ops = if ws_mode != diff::WhitespaceMode::Exact {
        raw_ops
    } else {
        adjust_ops_for_trailing_newline(
            raw_ops,
            a_file.lines.len(),
            b_file.lines.len(),
            a_file.ends_with_newline,
            b_file.ends_with_newline,
        )
    };
    let display_label = |op: &DiffOperand<'_>| -> String {
        match op {
            DiffOperand::Virtual(_) => "/dev/fd/procsub".to_string(),
            DiffOperand::File(p) => (*p).to_string(),
        }
    };
    let la = display_label(&operands[0]);
    let lb = display_label(&operands[1]);
    let text_differs = ops.iter().any(|op| !matches!(op, DiffOp::Equal(_, _)));
    if !text_differs {
        if exact_bytes_mode && a_bytes != b_bytes {
            let msg = if brief {
                format!("Files {la} and {lb} differ\n")
            } else {
                format!("Binary files {la} and {lb} differ\n")
            };
            return (1, msg.into_bytes(), Vec::new());
        }
        return (0, Vec::new(), Vec::new());
    }
    if brief {
        return (1, format!("Files {la} and {lb} differ\n").into_bytes(), Vec::new());
    }
    if normal {
        return (1, format_normal(&a_file, &b_file, &ops).into_bytes(), Vec::new());
    }
    let mut out = format!("--- {la}\n+++ {lb}\n");
    out.push_str(&format_unified_hunks(
        &a_file.lines,
        &b_file.lines,
        a_file.ends_with_newline,
        b_file.ends_with_newline,
        &ops,
        context_lines,
    ));
    (1, out.into_bytes(), Vec::new())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fastsh_textops_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn sort_keys_and_ties_follow_gnu_sort() {
        let cases = [
            // `-f` folds to upper case, so `_` comes last. A tie is decided by the bytes.
            ("'b\\nA\\na\\nB\\n_\\n' | sort -f", "A a B b _"),
            // Without `-t` a field starts with the blanks before it.
            ("'a  2\\nb 1\\n' | sort -k2,2", "a  2 b 1"),
            ("'a  2\\nb 1\\n' | sort -b -k2,2", "b 1 a  2"),
            ("'x\\ty z\\nx a z\\n' | sort -k2,2", "x\ty z x a z"),
            // With `-u` and `-s` the first of equal lines stays the first.
            ("'a\\nb\\n' | sort -r -n -u", "a"),
            ("'2 b\\n1 x\\n2 a\\n' | sort -s -k1,1", "1 x 2 b 2 a"),
            // A unit counts for more than the number before it.
            ("'2000K\\n1M\\n5\\n-1K\\n' | sort -h", "-1K 5 2000K 1M"),
            ("'+5\\n3\\n' | sort -n", "+5 3"),
            // Digits beyond the exact range of a float still count.
            ("'90071992547409931\\n90071992547409930\\n' | sort -n -u", "90071992547409930 90071992547409931"),
        ];
        for (script, expected) in cases {
            let r = crate::shell::run_command(&format!("printf {script}"), None, None).await.unwrap();
            assert_eq!(r.stdout.trim_end().replace('\n', " "), expected, "{script}: {}", r.stderr);
        }
        let mixed = crate::shell::run_command("printf 'a\\n' | sort -h -n", None, None).await.unwrap();
        assert_eq!(mixed.exit_code, 2, "{}", mixed.stdout);
    }

    #[test]
    fn version_cmp_matches_gnu_filevercmp_ordering() {
        use super::version_cmp;
        use std::cmp::Ordering;
        assert_eq!(version_cmp(b"1.0", b"1.0"), Ordering::Equal);
        assert_eq!(version_cmp(b"1.0", b"1.0.1"), Ordering::Less);
        assert_eq!(version_cmp(b"1.9", b"1.10"), Ordering::Less);
        assert_eq!(version_cmp(b"1.10", b"1.9"), Ordering::Greater);
        assert_eq!(version_cmp(b"1.0~rc1", b"1.0"), Ordering::Less);
        assert_eq!(version_cmp(b"1.0~rc1", b"1.0~rc2"), Ordering::Less);
        // Leading zeros are not significant for the version part.
        assert_eq!(version_cmp(b"1.01", b"1.1"), Ordering::Equal);
        assert_eq!(version_cmp(b"foo-1.2", b"foo-1.10"), Ordering::Less);
        // File suffixes only break ties after suffix-less prefixes compare equal.
        assert_eq!(version_cmp(b"a.tar.gz", b"a.zip"), Ordering::Less);
        assert_eq!(version_cmp(b"a-1.0.tar.gz", b"a-1.0.zip"), Ordering::Less);
        // Dotfiles sort before ordinary names.
        assert_eq!(version_cmp(b".a", b"a"), Ordering::Less);
        assert_eq!(version_cmp(b"", b"0"), Ordering::Less);
        // Uneven non-digit runs never index past the end.
        assert_eq!(version_cmp(b"a", b"ab"), Ordering::Less);
        assert_eq!(version_cmp(b"a~", b"a"), Ordering::Less);
    }

    #[tokio::test]
    async fn sort_version_orders_naturally_and_keeps_unsupported_modifiers_an_error() {
        let r = crate::shell::run_command(
            "printf '1.10\\n1.9\\n1.0~rc1\\n1.0\\n1.0.1\\n' | sort -V",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        let lines: Vec<&str> = r.stdout.lines().collect();
        assert_eq!(
            lines,
            ["1.0~rc1", "1.0", "1.0.1", "1.9", "1.10"],
            "{}",
            r.stdout
        );

        let r_long =
            crate::shell::run_command("printf 'v1.10\\nv1.9\\n' | sort --version-sort", None, None)
                .await
                .unwrap();
        assert_eq!(r_long.exit_code, 0, "{}", r_long.stderr);
        assert_eq!(r_long.stdout, "v1.9\nv1.10\n", "{}", r_long.stderr);

        let r_key = crate::shell::run_command(
            "printf 'x 1.10\\ny 1.9\\nz 1.10\\n' | sort -k2V",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_key.exit_code, 0, "{}", r_key.stderr);
        assert_eq!(r_key.stdout, "y 1.9\nx 1.10\nz 1.10\n", "{}", r_key.stderr);

        let r_uniq = crate::shell::run_command("printf '1.01\\n1.1\\n' | sort -V -u", None, None)
            .await
            .unwrap();
        assert_eq!(r_uniq.exit_code, 0, "{}", r_uniq.stderr);
        assert_eq!(r_uniq.stdout, "1.01\n", "{}", r_uniq.stderr);

        let r_bad = crate::shell::run_command("printf 'a\\n' | sort -k1Z", None, None)
            .await
            .unwrap();
        assert_eq!(r_bad.exit_code, 2, "{}", r_bad.stdout);
        assert!(
            r_bad.stderr.contains("unsupported key modifier"),
            "{}",
            r_bad.stderr
        );
    }

    #[test]
    fn split_lines_with_eol_keeps_each_record_ending() {
        use super::split_lines_with_eol;
        let got: Vec<_> = split_lines_with_eol("a\r\nb\nc").collect();
        assert_eq!(got, [("a", "\r\n"), ("b", "\n"), ("c", "")]);
        let got: Vec<_> = split_lines_with_eol("x\n\r\n").collect();
        assert_eq!(got, [("x", "\n"), ("", "\r\n")]);
        let got: Vec<_> = split_lines_with_eol("lone\rcr\n").collect();
        assert_eq!(got, [("lone\rcr", "\n")]);
        assert_eq!(split_lines_with_eol("").count(), 0);
        assert_eq!(super::dominant_eol("a\r\nb\r\nc\n"), "\r\n");
        assert_eq!(super::dominant_eol("a\r\nb\n"), "\n");
        assert_eq!(super::dominant_eol("no-eol"), "\n");
    }

    #[tokio::test]
    async fn sort_and_uniq_preserve_per_line_crlf_and_never_glue_unterminated_records() {
        let dir = temp_dir("crlf_lines");
        let cwd_s = dir.to_string_lossy().into_owned();
        let run = |cmd: &'static str| {
            let cwd_s = cwd_s.clone();
            async move {
                let r = crate::shell::run_command(cmd, Some(&cwd_s), None)
                    .await
                    .unwrap();
                assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
                r.stdout
            }
        };

        // Mixed endings keep each record's own ending; the unterminated record
        // gets the dominant ending (tie -> `\n`) instead of being glued on.
        fs::write(dir.join("mixed.txt"), "b\r\na\nc").unwrap();
        assert_eq!(run("sort mixed.txt").await, "a\nb\r\nc\n");

        // All-CRLF input: the unterminated last record sorts first and still
        // gets a CRLF, so it never concatenates with the next record.
        fs::write(dir.join("crlf.txt"), "z\r\ny\r\nx").unwrap();
        assert_eq!(run("sort crlf.txt").await, "x\r\ny\r\nz\r\n");
        assert_eq!(run("sort -r crlf.txt").await, "z\r\ny\r\nx\r\n");

        // CRLF never leaks into sort keys (`a\r` must equal `a` for -u).
        fs::write(dir.join("dups.txt"), "a\r\na\nb\r\n").unwrap();
        assert_eq!(run("sort -u dups.txt").await, "a\r\nb\r\n");

        // uniq: a group keeps the ending of its first record.
        fs::write(dir.join("u.txt"), "a\r\na\r\nb\nb").unwrap();
        assert_eq!(run("uniq u.txt").await, "a\r\nb\n");
        assert_eq!(run("uniq -c u.txt").await, "      2 a\r\n      2 b\n");

        // In-place uniq keeps CRLF exactly once (no `\r\r\n`).
        fs::write(dir.join("ip.txt"), "q\r\nq\r\nr\r\n").unwrap();
        let _ = run("uniq ip.txt ip.txt").await;
        assert_eq!(fs::read(dir.join("ip.txt")).unwrap(), b"q\r\nr\r\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sed_leaves_anything_it_cannot_do_exactly_to_the_real_sed() {
        use super::{sed_unsupported_reason, SED_FLAGS};
        use crate::args::{ParseOptions, PosixArgParser};
        let reason = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            sed_unsupported_reason(&args)
        };
        for script in [
            "s/a/b/",
            "s/a/b/2g",
            "s|/x|/y|g",
            "1,/re/d",
            "0,/re/s//x/",
            "$!d",
            "2,1p",
            "/a\\|b/p",
            "s/\\(foo\\|bar\\)/x/",
            "s/[0-9]\\{2,\\}/N/",
            "s/.*/\\U&/",
            "a text; kept",
            "s/\\<a\\>/b/I",
        ] {
            assert_eq!(reason(&[script]), None, "{script}");
        }
        for script in [
            "=",
            "N",
            "$!N;s/\\n//",
            "h;G",
            "x",
            "y/a/b/",
            "1{p}",
            "1~2p",
            "a A\\nB\\",
            "1,+2p",
            "w out",
            "r in",
            "q5",
            "1,2q",
            "n;d",
            "s/a/b/w out",
            "s/a/b/m",
            "s/a/\\1/",
            "s/\\(a\\)*/x/",
            "s/a\\|ab/x/",
            "s/^*/x/",
            "s/a^/x/",
            "s/\\r$//",
            "s/a/\\r/",
            "s/\\d/x/",
            "s/\\x41/x/",
            "s/a/\\x41/",
            "s//x/",
            "/a/,/b/s//x/",
            "0p",
            "c\\",
            "s/[[.a.]]/x/",
        ] {
            assert!(reason(&[script]).is_some(), "{script}");
        }
        // Lazy in a Rust regex, but `(a*)?` in GNU sed.
        assert!(reason(&["-E", "s/a*?/x/"]).is_some());
        for args in [["-n", "-z", "p"], ["-n", "-s", "p"], ["-n", "-f", "x.sed"]] {
            assert_eq!(reason(&args), None, "unknown flags take the generic path");
            assert!(PosixArgParser::parse(
                "sed",
                SED_FLAGS,
                &args.map(String::from),
                ParseOptions::default()
            )
            .is_err());
        }
    }

    #[tokio::test]
    async fn sed_edits_match_gnu_and_a_bad_script_leaves_the_file_alone() {
        let dir = std::env::temp_dir().join(format!("fastsh_sed_gnu_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cwd = dir.to_string_lossy().into_owned();
        let file = dir.join("f");
        for (input, command, expected) in [
            ("abc\n", r"sed -i 's/abc/\U&/' f", "ABC\n"),
            (
                "ab cd\n",
                r"sed -i 's/\(a\)\(b\) \(.*\)/\u\1\U\2 \L\3\E!/' f",
                "AB cd!\n",
            ),
            ("ABC\n", r"sed -i 's/.*/\L\u&/' f", "Abc\n"),
            ("a\nb\na\n", "sed -i '0,/a/s/a/A/' f", "A\nb\na\n"),
            ("a\nb\na\n", "sed -i '1,/a/s/a/A/' f", "A\nb\nA\n"),
            ("a\nb\n", "sed -i '2,1d' f", "a\n"),
            ("a\nb\nc\n", "sed -i '2!d' f", "b\n"),
            ("a\nb", "sed -i -n '$p' f", "b"),
            ("a\nb\nc\n", "sed -i 2q f", "a\nb\n"),
        ] {
            std::fs::write(&file, input).unwrap();
            let r = crate::shell::run_command(command, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 0, "{command}: {}", r.stderr);
            assert_eq!(
                std::fs::read_to_string(&file).unwrap(),
                expected,
                "{command}"
            );
        }
        std::fs::write(&file, "abc\n").unwrap();
        let r = crate::shell::run_command(r"sed -i 's/a/\1/' f", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r.exit_code, 1, "{}", r.stderr);
        assert!(r.stderr.contains("invalid reference \\1"), "{}", r.stderr);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "abc\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sed_bracket_lowering_doubles_literal_backslash_exactly_once() {
        use super::sed_pattern_to_rust_regex as lower;
        assert_eq!(lower(r"[\]", false), r"[\\]");
        assert_eq!(lower(r"[\.]\(a\)", false), r"[\\.](a)");
        assert_eq!(lower(r"[\t ]*$", false), r"[\t ]*$");
        assert_eq!(
            lower(r"[\x41\o102\d67\cA]", true),
            r"[\x{41}\x{42}\x{43}\x{01}]"
        );
        assert_eq!(lower(r"[a[]", true), r"[a\[]");
        assert_eq!(lower(r"[[:space:]]x", true), r"[[:space:]]x");
        assert_eq!(lower(r"[^]\]", true), r"[^]\\]");
        assert_eq!(lower(r"[a&&b]", true), r"[a\&\&b]");
        // Outside brackets escapes pass through untouched.
        assert_eq!(lower(r"\.\[x", true), r"\.\[x");
    }

    #[test]
    fn regex_class_state_modes_differ_only_for_backslash_inside_brackets() {
        use super::{RegexClassMode, RegexClassState};
        // Awk: `\]` is an escape unit and never closes the class.
        let mut awk = RegexClassState::new(RegexClassMode::AwkEscapeBackslash);
        awk.step('[', Some('a'));
        awk.step('a', Some('\\'));
        assert!(awk.backslash_escapes_next());
        awk.step_escape();
        assert!(awk.in_class());
        awk.step(']', None);
        assert!(!awk.in_class());

        // Sed (the default): `\` is a member; the `]` after it closes.
        let mut sed = RegexClassState::default();
        sed.step('[', Some('\\'));
        assert!(!sed.backslash_escapes_next());
        sed.step('\\', Some(']'));
        sed.step(']', None);
        assert!(!sed.in_class());
        assert!(sed.backslash_escapes_next());
    }

    #[tokio::test]
    async fn sed_gnu_bracket_backslash_semantics() {
        let dir = temp_dir("sed_brackets");
        let cwd_s = dir.to_string_lossy().into_owned();
        fs::write(dir.join("bs.txt"), "a\\b\n").unwrap();
        fs::write(dir.join("dot.txt"), "x.a\ny\\a\nza\n").unwrap();
        fs::write(dir.join("ws.txt"), "cat \t \nhat\n").unwrap();
        fs::write(dir.join("sl.txt"), "a/b\nc\\d\n").unwrap();
        let cases: [(&str, &str); 6] = [
            (r"sed 's/[\]/X/' bs.txt", "aXb\n"),
            (r"sed 's/[\.]\(a\)/\1/' dot.txt", "xa\nya\nza\n"),
            (r"sed 's/[\t ]*$//' ws.txt", "cat\nhat\n"),
            (r"sed 's/[\/]/X/' sl.txt", "aXb\nc\\d\n"),
            (r"sed -n '/[\]/p' bs.txt", "a\\b\n"),
            (r"sed -E 's/[\.]+/_/g' dot.txt", "x_a\ny_a\nza\n"),
        ];
        for (cmd, want) in cases {
            let r = crate::shell::run_command(cmd, Some(&cwd_s), None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(r.stdout, want, "{cmd}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn diff_treats_dev_null_as_empty_operand() {
        let dir = temp_dir("diff_null");
        fs::write(dir.join("new.txt"), "hello\n").unwrap();
        let cwd_s = dir.to_string_lossy().into_owned();
        let r = crate::shell::run_command("diff -u /dev/null new.txt", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r.exit_code, 1, "{}", r.stderr);
        assert!(r.stderr.is_empty(), "{}", r.stderr);
        assert!(r.stdout.contains("--- /dev/null"), "{}", r.stdout);
        assert!(r.stdout.contains("+hello"), "{}", r.stdout);

        let r_rev = crate::shell::run_command("diff -u new.txt NUL", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r_rev.exit_code, 1, "{}", r_rev.stderr);
        assert!(r_rev.stdout.contains("-hello"), "{}", r_rev.stdout);

        let r_same = crate::shell::run_command("diff /dev/null NUL", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r_same.exit_code, 0, "{}", r_same.stderr);
        assert!(r_same.stdout.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn uniq_output_to_dev_null_discards_and_sed_in_place_rejects_it() {
        let dir = temp_dir("uniq_null");
        fs::write(dir.join("in.txt"), "a\na\nb\n").unwrap();
        let cwd_s = dir.to_string_lossy().into_owned();
        let r = crate::shell::run_command("uniq in.txt /dev/null", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert!(r.stdout.is_empty());
        assert!(!dir.join("dev").exists());

        let r_sed = crate::shell::run_command("sed -i s/a/b/ /dev/null", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_ne!(r_sed.exit_code, 0);
        assert!(r_sed.stderr.contains("not a regular file"), "{}", r_sed.stderr);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn uniq_in_place_preserves_encoding_and_refuses_lossy_rewrite() {
        let dir = temp_dir("uniq_inplace");
        let cwd_s = dir.to_string_lossy().into_owned();

        // UTF-8 + CRLF round-trips exactly.
        fs::write(dir.join("s.txt"), "x\r\nx\r\ny\r\n").unwrap();
        let r = crate::shell::run_command("uniq s.txt s.txt", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(fs::read(dir.join("s.txt")).unwrap(), b"x\r\ny\r\n");

        // Same file spelled differently is still detected as in-place.
        fs::write(dir.join("t.txt"), "q\nq\n").unwrap();
        let r_alias = crate::shell::run_command("uniq t.txt ./T.TXT", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r_alias.exit_code, 0, "{}", r_alias.stderr);
        assert_eq!(fs::read(dir.join("t.txt")).unwrap(), b"q\n");

        // Invalid UTF-8 (lone 0xFF) must never be replaced with U+FFFD.
        let bad: &[u8] = b"a\xff\na\xff\nb\n";
        fs::write(dir.join("bad.txt"), bad).unwrap();
        let r_bad = crate::shell::run_command("uniq bad.txt bad.txt", Some(&cwd_s), None)
            .await
            .unwrap();
        let after = fs::read(dir.join("bad.txt")).unwrap();
        assert!(
            !after.windows(3).any(|w| w == "\u{fffd}".as_bytes()),
            "U+FFFD leaked into in-place uniq output: {after:?} (exit {}, err {})",
            r_bad.exit_code,
            r_bad.stderr
        );
        if r_bad.exit_code != 0 {
            assert_eq!(after, bad, "refused rewrite must leave the file untouched");
            assert!(r_bad.stderr.contains("refusing"), "{}", r_bad.stderr);
        } else {
            // A lossless legacy code page round-trips the raw byte exactly.
            assert_eq!(after, b"a\xff\nb\n", "lossless rewrite must keep raw bytes");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
