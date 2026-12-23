use std::collections::{HashMap, HashSet};

use grep_matcher::Matcher;
use grep_regex::RegexMatcherBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::builtins_code;
use crate::output;

// ============================================================================
// 1. CommonMark FenceTracker & UTF-8 Fence-Safe Cutting
// ============================================================================

pub(crate) fn fence_marker(line: &str) -> Option<(u8, usize)> {
    let trimmed = line.trim_start_matches(' ');
    let indent = line.len() - trimmed.len();
    if indent > 3 {
        return None;
    }
    let first = *trimmed.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = trimmed.bytes().take_while(|&b| b == first).count();
    if count >= 3 {
        Some((first, count))
    } else {
        None
    }
}

#[derive(Default, Clone, Debug)]
pub(crate) struct FenceTracker {
    active: Option<(u8, usize)>,
}

impl FenceTracker {
    /// Updates fence state for `line`. Returns `true` if `line` is a fence line or inside a fence.
    pub(crate) fn feed_line(&mut self, line: &str) -> bool {
        let clean = line.trim_end_matches('\r');
        if let Some((fc, flen)) = self.active {
            if let Some((c, len)) = fence_marker(clean) {
                let after = clean.trim_start_matches(' ')[len..].trim();
                if c == fc && len >= flen && after.is_empty() {
                    self.active = None;
                }
            }
            return true;
        }
        if let Some((fc, flen)) = fence_marker(clean) {
            if fc == b'`' && clean.trim_start_matches(' ')[flen..].contains('`') {
                return false;
            }
            self.active = Some((fc, flen));
            return true;
        }
        false
    }

    pub(crate) fn closing_fence(&self) -> Option<String> {
        self.active
            .map(|(fc, flen)| std::iter::repeat_n(fc as char, flen).collect())
    }
}

pub(crate) fn truncate_utf8_fence_safe(text: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if text.len() <= max_bytes && !text.contains("```") && !text.contains("~~~") {
        return text.to_string();
    }
    output::fit_utf8_fence_safe(text, max_bytes, output::CutMode::Head)
}

// ============================================================================
// 2. Unified Single-Pass Document Structure Classifier & Chunk Index
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocKind {
    Json,
    Table,
    BuildLog,
    Markdown,
    Code,
    Diff,
    Flat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Chunk {
    pub start_line: usize,
    pub end_line: usize,
    pub level: u8,
    pub heading: String,
    pub breadcrumb: String,
    pub preview: String,
    pub is_boilerplate: bool,
    pub has_code: bool,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// Bump whenever the meaning of any serialized `CachedStructure` field
/// changes: sidecars with another version are dropped at load and the
/// caller takes the fresh-analyze path instead.
pub(crate) const CACHED_STRUCTURE_VERSION: u32 = 1;

/// Structural map of one cached web display body, computed once at cache
/// write so warm `--query` / `--find` / `--section` calls skip the per-line
/// classification, chunk parse, and BM25 sub-chunk split.
///
/// Every consumer re-checks `applies_to(text)` (exact byte length +
/// in-bounds, ordered, char-boundary ranges) before slicing, so a stale or
/// corrupted sidecar degrades to the fresh path instead of panicking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CachedStructure {
    #[serde(default)]
    pub version: u32,
    /// Byte length of the text this structure was built from.
    #[serde(default)]
    pub text_len: usize,
    /// `DocProfile::analyze(text, Some("md"), true)` kind / chunks: exactly
    /// what the web `--query` path and the Markdown digest compute fresh.
    pub kind: DocKind,
    pub chunks: Vec<Chunk>,
    pub sub_chunks: Vec<Chunk>,
    /// `parse_chunks(text, classify_doc(text, None))`: the no-hint map that
    /// fresh `--find` breadcrumbs use (code-kind selection is hint-gated, so
    /// it can differ from `chunks`).
    #[serde(default)]
    pub find_chunks: Option<Vec<Chunk>>,
}

impl CachedStructure {
    pub(crate) fn build_for_cache(text: &str) -> Self {
        let profile = DocProfile::analyze(text, Some("md"), true);
        let sub_chunks = split_for_bm25(text, &profile.chunks);
        let find_chunks = parse_chunks(text, classify_doc(text, None));
        Self {
            version: CACHED_STRUCTURE_VERSION,
            text_len: text.len(),
            kind: profile.kind,
            chunks: profile.chunks,
            sub_chunks,
            find_chunks: Some(find_chunks),
        }
    }

    /// True only when this structure was built for `text`'s exact length and
    /// every stored range is in bounds, start <= end, non-decreasing, and on
    /// char boundaries. A same-length corruption of a persisted sidecar (still
    /// valid JSON) fails here instead of panicking a later slice.
    pub(crate) fn applies_to(&self, text: &str) -> bool {
        fn ranges_ok(chunks: &[Chunk], text: &str) -> bool {
            let (mut prev_start, mut prev_end) = (0usize, 0usize);
            for c in chunks {
                if c.byte_start > c.byte_end
                    || c.byte_end > text.len()
                    || c.byte_start < prev_start
                    || c.byte_end < prev_end
                    || !text.is_char_boundary(c.byte_start)
                    || !text.is_char_boundary(c.byte_end)
                {
                    return false;
                }
                prev_start = c.byte_start;
                prev_end = c.byte_end;
            }
            true
        }
        self.version == CACHED_STRUCTURE_VERSION
            && self.text_len == text.len()
            && ranges_ok(&self.chunks, text)
            && ranges_ok(&self.sub_chunks, text)
            && self
                .find_chunks
                .as_deref()
                .is_none_or(|f| ranges_ok(f, text))
    }

    pub(crate) fn approx_bytes(&self) -> usize {
        self.chunks
            .iter()
            .chain(self.sub_chunks.iter())
            .chain(self.find_chunks.iter().flatten())
            .map(|c| c.heading.len() + c.breadcrumb.len() + c.preview.len() + 112)
            .sum()
    }
}

/// Cached Markdown-hint structure usable for `text` under `kind_hint`.
fn md_structure_for<'s>(
    structure: Option<&'s CachedStructure>,
    text: &str,
    kind_hint: Option<&str>,
) -> Option<&'s CachedStructure> {
    structure.filter(|s| kind_hint == Some("md") && s.applies_to(text))
}

fn parse_atx_heading(line: &str) -> Option<(u8, String)> {
    let trimmed = line.trim_end_matches('\r').trim_start_matches(' ');
    if line.len() - line.trim_start_matches(' ').len() > 3 {
        return None;
    }
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let title = rest.trim().trim_end_matches('#').trim();
    if title.is_empty() {
        return None;
    }
    Some((hashes as u8, title.to_string()))
}

fn is_boilerplate_heading(heading_text: &str) -> bool {
    let low = heading_text.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "trait implementations"
            | "auto trait implementations"
            | "blanket implementations"
            | "references"
            | "bibliography"
            | "footnotes"
            | "see also"
            | "external links"
    ) || low.starts_with("trait implementations")
        || low.starts_with("blanket implementations")
        || low.starts_with("auto trait implementations")
}

fn is_yaml_kv_line(tr: &str) -> bool {
    if tr.starts_with('#') {
        return false;
    }
    let body = tr.strip_prefix("- ").unwrap_or(tr).trim_start();
    let Some((k, v)) = body.split_once(':') else {
        return false;
    };
    let k = k.trim();
    !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && (v.is_empty() || v.starts_with(' '))
}

fn is_shell_construct_line(tr: &str) -> bool {
    tr.starts_with("export ")
        || tr.starts_with("set -")
        || tr.starts_with("local ")
        || tr.starts_with("readonly ")
        || tr.starts_with("source ")
        || tr.starts_with("alias ")
        || tr == "fi"
        || tr == "done"
        || tr == "esac"
        || tr.starts_with("if [")
        || tr.starts_with("if [[")
}

fn is_source_comment_line(tr: &str) -> bool {
    tr.starts_with("//") || tr.starts_with("/*") || tr.starts_with("* ")
}

const SIG_UNCOMPUTED: u8 = 0xff;
const SIG_CHATTER_OR_PASS: u8 = 1 << 0;
const SIG_ERROR: u8 = 1 << 1;
const SIG_WARNING: u8 = 1 << 2;
const SIG_STRUCTURED: u8 = 1 << 3;

#[inline]
fn encode_line_signal(sig: output::LineSignal) -> u8 {
    let mut bits = 0u8;
    if sig.is_chatter_or_pass {
        bits |= SIG_CHATTER_OR_PASS;
    }
    match sig.level {
        output::SignalLevel::Error => bits |= SIG_ERROR,
        output::SignalLevel::Warning => bits |= SIG_WARNING,
        output::SignalLevel::None => {}
    }
    if sig.is_structured_error {
        bits |= SIG_STRUCTURED;
    }
    bits
}

pub(crate) struct DocProfile<'a> {
    pub kind: DocKind,
    pub total_lines: usize,
    pub parsed_json: Option<Value>,
    pub json_parse_attempted: bool,
    pub segments: Vec<&'a str>,
    pub line_signals: Vec<u8>,
    pub chunks: Vec<Chunk>,
}

impl<'a> DocProfile<'a> {
    pub(crate) fn analyze(text: &'a str, kind_hint: Option<&str>, build_chunks: bool) -> Self {
        let trimmed = text.trim_start();
        if trimmed.is_empty() {
            return Self {
                kind: DocKind::Flat,
                total_lines: 0,
                parsed_json: None,
                json_parse_attempted: false,
                segments: Vec::new(),
                line_signals: Vec::new(),
                chunks: Vec::new(),
            };
        }

        let mut parsed_json = None;
        let mut json_parse_attempted = false;
        if trimmed.starts_with(['{', '[']) {
            json_parse_attempted = true;
            let is_json = match serde_json::from_str::<Value>(trimmed) {
                Ok(val) => {
                    parsed_json = Some(val);
                    true
                }
                Err(_) => {
                    if kind_hint == Some("json") {
                        true
                    } else {
                        let mut non_empty = trimmed.lines().filter(|l| !l.trim().is_empty());
                        let first_two_ok = matches!(
                            (non_empty.next(), non_empty.next()),
                            (Some(l1), Some(l2))
                                if serde_json::from_str::<Value>(l1.trim()).is_ok()
                                    && serde_json::from_str::<Value>(l2.trim()).is_ok()
                        );
                        first_two_ok
                            || (text.lines().take(3).count() <= 2
                                && text.len() > 1024
                                && trimmed.contains("\":"))
                    }
                }
            };
            if is_json {
                let (segments, chunks) = if build_chunks {
                    let (segs, starts) = collect_segments(text);
                    let chs = parse_chunks_from_segments(text, DocKind::Json, &segs, &starts);
                    (segs, chs)
                } else {
                    (Vec::new(), Vec::new())
                };
                let total_lines = if !segments.is_empty() {
                    segments.len()
                } else {
                    text.lines().count().max(1)
                };
                return Self {
                    kind: DocKind::Json,
                    total_lines,
                    parsed_json,
                    json_parse_attempted,
                    segments,
                    line_signals: Vec::new(),
                    chunks,
                };
            }
        }

        let mut segments = Vec::new();
        let mut line_starts = Vec::new();
        let mut line_signals = Vec::new();
        let mut pos = 0usize;

        let mut non_empty_cnt = 0usize;
        let mut chatter_or_pass = 0usize;
        let mut hard_err_cnt = 0usize;
        let mut warn_cnt = 0usize;
        let mut heading_cnt = 0usize;
        let mut h2_plus_cnt = 0usize;
        let mut code_sym_cnt = 0usize;
        let mut yaml_kv_cnt = 0usize;
        let mut shell_kw_cnt = 0usize;
        let mut has_shebang = false;
        let mut pipe_rows = 0usize;
        let mut csv_cols: HashMap<usize, usize> = HashMap::new();
        let mut has_diff_git = false;
        let mut has_diff_minus = false;
        let mut has_diff_plus = false;
        let mut has_diff_hunk = false;

        let mut ft = FenceTracker::default();
        let mut lower_buf = String::with_capacity(256);

        for (idx, seg) in text.split_inclusive('\n').enumerate() {
            line_starts.push(pos);
            pos += seg.len();
            segments.push(seg);

            let line = seg.trim_end_matches(['\n', '\r']);
            let tr = line.trim();
            if tr.is_empty() {
                ft.feed_line(line);
                line_signals.push(0);
                continue;
            }
            non_empty_cnt += 1;
            if idx == 0 && tr.starts_with("#!") {
                has_shebang = true;
            }

            let skip_log_signals =
                !matches!(kind_hint, Some("log" | "failed")) && is_source_comment_line(tr);
            if skip_log_signals {
                line_signals.push(SIG_UNCOMPUTED);
            } else {
                let sig = output::analyze_signal_line_with_buf(tr, &mut lower_buf);
                line_signals.push(encode_line_signal(sig));
                if sig.is_chatter_or_pass {
                    chatter_or_pass += 1;
                } else {
                    match sig.level {
                        output::SignalLevel::Error => {
                            hard_err_cnt += 1;
                        }
                        output::SignalLevel::Warning => warn_cnt += 1,
                        output::SignalLevel::None => {}
                    }
                }
            }

            if idx < 400 {
                if tr.starts_with("diff --git ") {
                    has_diff_git = true;
                } else if tr.starts_with("--- ") {
                    has_diff_minus = true;
                } else if tr.starts_with("+++ ") {
                    has_diff_plus = true;
                } else if tr.starts_with("@@ ") {
                    has_diff_hunk = true;
                }
            }

            let in_fence = ft.feed_line(line);
            if !in_fence {
                if let Some((lvl, _)) = parse_atx_heading(line) {
                    heading_cnt += 1;
                    if lvl >= 2 {
                        h2_plus_cnt += 1;
                    }
                } else if idx < 300 {
                    if builtins_code::looks_like_code_symbol(line) {
                        code_sym_cnt += 1;
                    }
                    if is_yaml_kv_line(tr) {
                        yaml_kv_cnt += 1;
                    }
                    if is_shell_construct_line(tr) {
                        shell_kw_cnt += 1;
                    }
                }
                if idx < 200 {
                    if tr.starts_with('|') && tr.ends_with('|') && tr.matches('|').count() >= 3 {
                        pipe_rows += 1;
                    } else {
                        let commas = tr.matches(',').count();
                        if commas >= 2 {
                            *csv_cols.entry(commas).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
        line_starts.push(pos);

        let kind = {
            if has_diff_git || (has_diff_minus && has_diff_plus && has_diff_hunk) {
                DocKind::Diff
            } else {
                let crit_cnt = hard_err_cnt + warn_cnt;
                if chatter_or_pass >= 5
                    || (crit_cnt >= 2 && chatter_or_pass >= 2)
                    || (kind_hint == Some("log")
                        && (hard_err_cnt >= 1 || warn_cnt >= 2 || chatter_or_pass >= 1))
                {
                    DocKind::BuildLog
                } else if kind_hint == Some("failed") && crit_cnt >= 1 {
                    // Not a known build tool and no progress lines: a line that mentions an error
                    // does not make other text a log. `Flat` shows start, end and the error lines.
                    DocKind::Flat
                } else {
                    let sample_non_empty = non_empty_cnt.min(200);
                    let max_csv = csv_cols.values().copied().max().unwrap_or(0);
                    if kind_hint == Some("csv")
                        || (sample_non_empty >= 4
                            && (pipe_rows * 100 / sample_non_empty >= 60
                                || max_csv * 100 / sample_non_empty >= 60))
                    {
                        DocKind::Table
                    } else if code_sym_cnt >= 3 && kind_hint != Some("md") {
                        DocKind::Code
                    } else if kind_hint != Some("md")
                        && h2_plus_cnt == 0
                        && (has_shebang
                            || code_sym_cnt >= 1
                            || yaml_kv_cnt >= 3
                            || shell_kw_cnt >= 2)
                    {
                        if code_sym_cnt >= 1 {
                            DocKind::Code
                        } else {
                            DocKind::Flat
                        }
                    } else if heading_cnt >= 2 {
                        DocKind::Markdown
                    } else {
                        DocKind::Flat
                    }
                }
            }
        };

        let total_lines = segments.len().max(1);
        let chunks = if build_chunks {
            parse_chunks_from_segments(text, kind, &segments, &line_starts)
        } else {
            Vec::new()
        };

        Self {
            kind,
            total_lines,
            parsed_json,
            json_parse_attempted,
            segments,
            line_signals,
            chunks,
        }
    }

    pub(crate) fn has_any_error(&self) -> bool {
        self.line_signals.iter().enumerate().any(|(idx, &sig)| {
            if sig == SIG_UNCOMPUTED {
                self.segments
                    .get(idx)
                    .is_some_and(|s| output::is_hard_error_line(s.trim()))
            } else {
                (sig & SIG_ERROR) != 0
            }
        })
    }

    fn trimmed_lines(&self) -> Vec<&'a str> {
        self.segments
            .iter()
            .map(|seg| seg.trim_end_matches(['\n', '\r']))
            .collect()
    }
}

fn collect_segments(text: &str) -> (Vec<&str>, Vec<usize>) {
    let segments: Vec<&str> = text.split_inclusive('\n').collect();
    let mut line_starts = Vec::with_capacity(segments.len() + 1);
    let mut pos = 0usize;
    for seg in &segments {
        line_starts.push(pos);
        pos += seg.len();
    }
    line_starts.push(pos);
    (segments, line_starts)
}

pub(crate) fn classify_doc(text: &str, kind_hint: Option<&str>) -> DocKind {
    DocProfile::analyze(text, kind_hint, false).kind
}

const MAX_MD_LINK_DEPTH: usize = 8;

fn is_anchor_glyph(s: &str) -> bool {
    matches!(s.trim(), "§" | "¶" | "#" | "🔗")
}

struct MdDelimiters {
    match_bracket: Vec<usize>,
    match_paren: Vec<usize>,
}

fn precompute_md_delimiters(line: &str) -> MdDelimiters {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut match_bracket = vec![usize::MAX; n];
    let mut match_paren = vec![usize::MAX; n];
    let mut bracket_stack: Vec<usize> = Vec::new();
    let mut paren_stack: Vec<usize> = Vec::new();
    let mut i = 0usize;
    let mut in_tick = 0usize;

    while i < n {
        if bytes[i] == b'`' {
            let run = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            if in_tick == 0 {
                in_tick = run;
            } else if in_tick == run {
                in_tick = 0;
            }
            i += run;
            continue;
        }
        if in_tick == 0 {
            match bytes[i] {
                b'[' => bracket_stack.push(i),
                b']' => {
                    if let Some(open) = bracket_stack.pop() {
                        match_bracket[open] = i;
                    }
                }
                b'(' => paren_stack.push(i),
                b')' => {
                    if let Some(open) = paren_stack.pop() {
                        match_paren[open] = i;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }

    MdDelimiters {
        match_bracket,
        match_paren,
    }
}

fn scan_md_links_line(
    line: &str,
    strip_images: bool,
    rewrite: &mut impl FnMut(&str, &str) -> String,
) -> String {
    let bytes = line.as_bytes();
    let delim = precompute_md_delimiters(line);
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut in_tick = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            out.push_str(&line[i..i + run]);
            if in_tick == 0 {
                in_tick = run;
            } else if in_tick == run {
                in_tick = 0;
            }
            i += run;
            continue;
        }
        if in_tick == 0 && strip_images && bytes[i] == b'!' && bytes.get(i + 1) == Some(&b'[') {
            let j = delim.match_bracket[i + 1];
            if j != usize::MAX && bytes.get(j + 1) == Some(&b'(') {
                let k = delim.match_paren[j + 1];
                if k != usize::MAX {
                    i = k + 1;
                    continue;
                }
            }
        }
        if in_tick == 0 && bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!') {
            let j = delim.match_bracket[i];
            if j != usize::MAX && bytes.get(j + 1) == Some(&b'(') {
                let k = delim.match_paren[j + 1];
                if k != usize::MAX {
                    let label = &line[i + 1..j];
                    let target = line[j + 2..k].trim();
                    let url_only = target.split_whitespace().next().unwrap_or("");
                    out.push_str(&rewrite(label, url_only));
                    i = k + 1;
                    continue;
                }
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(crate) fn rewrite_md_links_line(
    line: &str,
    rewrite: &mut impl FnMut(&str, &str) -> String,
) -> String {
    scan_md_links_line(line, false, rewrite)
}

fn strip_md_links_inline_depth(s: &str, drop_bare_anchors: bool, depth: usize) -> String {
    let out = scan_md_links_line(s, true, &mut |label, _url| {
        if drop_bare_anchors && is_anchor_glyph(label) {
            return String::new();
        }
        if depth < MAX_MD_LINK_DEPTH && label.contains("](") {
            strip_md_links_inline_depth(label, drop_bare_anchors, depth + 1)
        } else {
            label.to_string()
        }
    });
    if depth > 0 {
        return out;
    }
    let mut collapsed = out.split_whitespace().collect::<Vec<_>>().join(" ");
    if drop_bare_anchors {
        loop {
            let trimmed = collapsed.trim_end();
            if let Some(rest) = trimmed.strip_suffix(" §").or_else(|| trimmed.strip_suffix(" ¶")) {
                collapsed = rest.trim_end().to_string();
            } else if is_anchor_glyph(trimmed) {
                collapsed.clear();
                break;
            } else {
                break;
            }
        }
    }
    collapsed
}

/// Strips inline Markdown links `[label](url) -> label` (handling backtick labels and balanced
/// parens/brackets) and optionally removes bare anchor glyph links such as `[§](#...)`.
fn strip_md_links_inline(s: &str, drop_bare_anchors: bool) -> String {
    strip_md_links_inline_depth(s, drop_bare_anchors, 0)
}

fn is_preview_noise_line(raw_trimmed: &str, cleaned: &str) -> bool {
    if cleaned.is_empty() {
        return true;
    }
    let c_low = cleaned.to_ascii_lowercase();
    if matches!(
        c_low.as_str(),
        "run" | "source" | "src" | "copy" | "expand" | "collapse" | "show declaration" | "read"
    ) {
        return true;
    }
    if raw_trimmed.contains("play.rust-lang.org") {
        return true;
    }
    let pct_count = raw_trimmed.bytes().filter(|&b| b == b'%').count();
    if pct_count >= 4
        && (raw_trimmed.contains("%0A")
            || raw_trimmed.contains("%0a")
            || raw_trimmed.contains("%5D")
            || raw_trimmed.contains("%5d")
            || raw_trimmed.contains("fn+main")
            || raw_trimmed.len() > 140)
    {
        return true;
    }
    cleaned.bytes().filter(|&b| b == b'%').count() >= 4
}

fn extract_preview(slice: &str, skip_first_line: bool) -> String {
    let mut ft = FenceTracker::default();
    let mut started = !skip_first_line;
    for raw in slice.lines() {
        let line = raw.trim_end_matches('\r');
        if !started {
            started = true;
            ft.feed_line(line);
            continue;
        }
        if ft.feed_line(line) {
            continue;
        }
        let tr = line.trim();
        if tr.is_empty()
            || tr.chars().all(|c| matches!(c, '-' | '=' | '*' | '_' | ' '))
            || tr.starts_with("![")
        {
            continue;
        }
        let stripped_prefix = tr.trim_start_matches(['>', '*', '-', '+', ' ']);
        let cleaned = strip_md_links_inline(stripped_prefix, true);
        if is_preview_noise_line(tr, &cleaned) {
            continue;
        }
        let clipped = if cleaned.len() > 110 {
            let b = output::floor_char_boundary(&cleaned, 109);
            format!("{}…", cleaned[..b].trim_end())
        } else {
            cleaned
        };
        return clipped;
    }
    String::new()
}

pub(crate) fn parse_chunks(text: &str, kind: DocKind) -> Vec<Chunk> {
    if text.is_empty() {
        return Vec::new();
    }
    let (segments, line_starts) = collect_segments(text);
    parse_chunks_from_segments(text, kind, &segments, &line_starts)
}

fn parse_chunks_from_segments(
    text: &str,
    kind: DocKind,
    segments: &[&str],
    line_starts: &[usize],
) -> Vec<Chunk> {
    if text.is_empty() || segments.is_empty() {
        return Vec::new();
    }

    let mut chunks = Vec::new();
    match kind {
        DocKind::Markdown => {
            struct SecStart {
                line_idx: usize,
                level: u8,
                heading: String,
                breadcrumb: String,
                is_boilerplate: bool,
                has_code: bool,
            }
            let mut stack: Vec<(u8, String, bool)> = Vec::new();
            let mut cur: Option<SecStart> = None;
            let mut intro_has_code = false;
            let mut ft = FenceTracker::default();

            for (idx, seg) in segments.iter().enumerate() {
                let line = seg.trim_end_matches(['\n', '\r']);
                let in_fence = ft.feed_line(line);
                if in_fence {
                    if let Some(ref mut c) = cur {
                        c.has_code = true;
                    } else {
                        intro_has_code = true;
                    }
                    continue;
                }
                if let Some((lvl, title)) = parse_atx_heading(line) {
                    if let Some(prev) = cur.take() {
                        let bs = line_starts[prev.line_idx];
                        let be = line_starts[idx];
                        chunks.push(Chunk {
                            start_line: prev.line_idx + 1,
                            end_line: idx,
                            level: prev.level,
                            heading: prev.heading,
                            breadcrumb: prev.breadcrumb,
                            preview: extract_preview(&text[bs..be], true),
                            is_boilerplate: prev.is_boilerplate,
                            has_code: prev.has_code,
                            byte_start: bs,
                            byte_end: be,
                        });
                    } else if idx > 0 {
                        let bs = 0;
                        let be = line_starts[idx];
                        if !text[bs..be].trim().is_empty() {
                            chunks.push(Chunk {
                                start_line: 1,
                                end_line: idx,
                                level: 0,
                                heading: "(intro)".to_string(),
                                breadcrumb: "(intro)".to_string(),
                                preview: extract_preview(&text[bs..be], false),
                                is_boilerplate: false,
                                has_code: intro_has_code,
                                byte_start: bs,
                                byte_end: be,
                            });
                        }
                    }
                    while stack.last().is_some_and(|(l, _, _)| *l >= lvl) {
                        stack.pop();
                    }
                    let cleaned_title = strip_md_links_inline(&title, true);
                    let display_title = if cleaned_title.is_empty() {
                        title
                    } else {
                        cleaned_title
                    };
                    let label = format!("{} {}", "#".repeat(lvl as usize), display_title);
                    let parent_bp = stack.last().is_some_and(|(_, _, bp)| *bp);
                    let bp = parent_bp || is_boilerplate_heading(&display_title);
                    stack.push((lvl, label.clone(), bp));
                    let breadcrumb = stack
                        .iter()
                        .map(|(_, t, _)| {
                            if t.len() <= 72 {
                                t.clone()
                            } else {
                                let b = output::floor_char_boundary(t, 71);
                                format!("{}…", &t[..b])
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" > ");
                    cur = Some(SecStart {
                        line_idx: idx,
                        level: lvl,
                        heading: label,
                        breadcrumb,
                        is_boilerplate: bp,
                        has_code: false,
                    });
                }
            }
            if let Some(prev) = cur {
                let bs = line_starts[prev.line_idx];
                let be = text.len();
                chunks.push(Chunk {
                    start_line: prev.line_idx + 1,
                    end_line: segments.len(),
                    level: prev.level,
                    heading: prev.heading,
                    breadcrumb: prev.breadcrumb,
                    preview: extract_preview(&text[bs..be], true),
                    is_boilerplate: prev.is_boilerplate,
                    has_code: prev.has_code,
                    byte_start: bs,
                    byte_end: be,
                });
            }
        }
        DocKind::Code => {
            let mut cur_start: Option<(usize, String)> = None;
            for (idx, seg) in segments.iter().enumerate() {
                let line = seg.trim_end_matches(['\n', '\r']);
                if builtins_code::looks_like_code_symbol(line) {
                    if let Some((s_idx, head)) = cur_start.take() {
                        let bs = line_starts[s_idx];
                        let be = line_starts[idx];
                        chunks.push(Chunk {
                            start_line: s_idx + 1,
                            end_line: idx,
                            level: 1,
                            heading: head.clone(),
                            breadcrumb: head,
                            preview: extract_preview(&text[bs..be], true),
                            is_boilerplate: false,
                            has_code: true,
                            byte_start: bs,
                            byte_end: be,
                        });
                    } else if idx > 0 && !text[0..line_starts[idx]].trim().is_empty() {
                        chunks.push(Chunk {
                            start_line: 1,
                            end_line: idx,
                            level: 0,
                            heading: "(imports/header)".into(),
                            breadcrumb: "(imports/header)".into(),
                            preview: extract_preview(&text[0..line_starts[idx]], false),
                            is_boilerplate: false,
                            has_code: true,
                            byte_start: 0,
                            byte_end: line_starts[idx],
                        });
                    }
                    let trimmed = line.trim();
                    let label = if trimmed.len() > 80 {
                        format!("{}…", &trimmed[..output::floor_char_boundary(trimmed, 79)])
                    } else {
                        trimmed.to_string()
                    };
                    cur_start = Some((idx, label));
                }
            }
            if let Some((s_idx, head)) = cur_start {
                let bs = line_starts[s_idx];
                chunks.push(Chunk {
                    start_line: s_idx + 1,
                    end_line: segments.len(),
                    level: 1,
                    heading: head.clone(),
                    breadcrumb: head,
                    preview: extract_preview(&text[bs..], true),
                    is_boilerplate: false,
                    has_code: true,
                    byte_start: bs,
                    byte_end: text.len(),
                });
            }
        }
        DocKind::Diff => {
            let mut cur: Option<(usize, u8, String, String)> = None;
            let mut cur_file = String::new();
            for (idx, seg) in segments.iter().enumerate() {
                let line = seg.trim_end_matches(['\n', '\r']);
                let header_opt = if line.starts_with("diff --git ") {
                    cur_file = line.split_whitespace().last().unwrap_or(line).to_string();
                    Some((1u8, line.to_string(), cur_file.clone()))
                } else if line.starts_with("--- ") && cur_file.is_empty() {
                    cur_file = line.trim_start_matches("--- ").to_string();
                    Some((1u8, line.to_string(), cur_file.clone()))
                } else if line.starts_with("@@ ") {
                    let bc = if cur_file.is_empty() {
                        line.to_string()
                    } else {
                        format!("{cur_file} > {line}")
                    };
                    Some((2u8, line.to_string(), bc))
                } else {
                    None
                };
                if let Some((lvl, hd, bc)) = header_opt {
                    if let Some((s_idx, plvl, phd, pbc)) = cur.take() {
                        let bs = line_starts[s_idx];
                        let be = line_starts[idx];
                        chunks.push(Chunk {
                            start_line: s_idx + 1,
                            end_line: idx,
                            level: plvl,
                            heading: phd,
                            breadcrumb: pbc,
                            preview: extract_preview(&text[bs..be], true),
                            is_boilerplate: false,
                            has_code: true,
                            byte_start: bs,
                            byte_end: be,
                        });
                    }
                    cur = Some((idx, lvl, hd, bc));
                }
            }
            if let Some((s_idx, plvl, phd, pbc)) = cur {
                let bs = line_starts[s_idx];
                chunks.push(Chunk {
                    start_line: s_idx + 1,
                    end_line: segments.len(),
                    level: plvl,
                    heading: phd,
                    breadcrumb: pbc,
                    preview: extract_preview(&text[bs..], true),
                    is_boilerplate: false,
                    has_code: true,
                    byte_start: bs,
                    byte_end: text.len(),
                });
            }
        }
        _ => {}
    }

    // Fallback or Flat / Table / BuildLog / Json -> paragraph-aware blocks (~15-30 lines)
    if chunks.is_empty() {
        let mut ft = FenceTracker::default();
        let mut cur_start = 0usize;
        let mut cur_has_code = false;
        for (idx, seg) in segments.iter().enumerate() {
            let line = seg.trim_end_matches(['\n', '\r']);
            let in_fence = ft.feed_line(line);
            if in_fence {
                cur_has_code = true;
            }
            let tr = line.trim();
            let is_break = !in_fence && (tr.is_empty() || tr == "---");
            let cur_len = idx.saturating_sub(cur_start) + 1;
            let at_eof = idx + 1 == segments.len();
            if (is_break && cur_len >= 12) || cur_len >= 32 || at_eof {
                let end_idx = idx + 1;
                let bs = line_starts[cur_start];
                let be = line_starts[end_idx];
                if !text[bs..be].trim().is_empty() {
                    let prev = extract_preview(&text[bs..be], false);
                    chunks.push(Chunk {
                        start_line: cur_start + 1,
                        end_line: end_idx,
                        level: 0,
                        heading: String::new(),
                        breadcrumb: String::new(),
                        preview: prev,
                        is_boilerplate: false,
                        has_code: cur_has_code,
                        byte_start: bs,
                        byte_end: be,
                    });
                }
                cur_start = end_idx;
                cur_has_code = false;
            }
        }
    }
    chunks
}

pub(crate) fn split_for_bm25(text: &str, chunks: &[Chunk]) -> Vec<Chunk> {
    let mut out = Vec::with_capacity(chunks.len());
    for c in chunks {
        if c.end_line.saturating_sub(c.start_line) < 35 {
            out.push(c.clone());
            continue;
        }
        let slice = &text[c.byte_start..c.byte_end];
        let segs: Vec<&str> = slice.split_inclusive('\n').collect();
        let mut offsets = Vec::with_capacity(segs.len() + 1);
        let mut off = c.byte_start;
        for s in &segs {
            offsets.push(off);
            off += s.len();
        }
        offsets.push(off);

        let mut ft = FenceTracker::default();
        let mut sub_start = 0usize;
        for (i, s) in segs.iter().enumerate() {
            let line = s.trim_end_matches(['\n', '\r']);
            let in_fence = ft.feed_line(line);
            let sub_len = i.saturating_sub(sub_start) + 1;
            let is_blank = !in_fence && line.trim().is_empty();
            let at_eof = i + 1 == segs.len();
            if !in_fence && ((is_blank && sub_len >= 16) || sub_len >= 35) || at_eof {
                let end_i = i + 1;
                let bs = offsets[sub_start];
                let be = offsets[end_i];
                if !text[bs..be].trim().is_empty() {
                    out.push(Chunk {
                        start_line: c.start_line + sub_start,
                        end_line: c.start_line + i,
                        level: c.level,
                        heading: c.heading.clone(),
                        breadcrumb: c.breadcrumb.clone(),
                        preview: String::new(),
                        is_boilerplate: c.is_boilerplate,
                        has_code: c.has_code,
                        byte_start: bs,
                        byte_end: be,
                    });
                }
                sub_start = end_i;
            }
        }
    }
    out
}

// ============================================================================
// 3. Identifier-Aware Pure-Rust BM25 + Breadcrumbs
// ============================================================================

const STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were", "how", "what",
    "does", "into", "your", "have", "can", "not", "use", "using", "about", "when", "where",
    "which", "but", "all", "any", "its", "our", "out",
];

fn is_stopword(t: &str) -> bool {
    STOPWORDS.contains(&t)
}

fn for_each_ident_part(raw: &str, emit: &mut impl FnMut(&str)) {
    // Fast path for plain lowercase ASCII words (zero allocation / zero clone).
    if raw.is_ascii() && !raw.contains('_') && !raw.bytes().any(|b| b.is_ascii_uppercase()) {
        if raw.len() >= 2 {
            emit(raw);
        }
        return;
    }

    let lower_full = raw.to_lowercase();
    let has_non_ascii = !raw.is_ascii();
    if lower_full.chars().count() >= 2 || has_non_ascii {
        emit(&lower_full);
    }
    if !raw.contains('_') && !raw.chars().any(|c| c.is_ascii_uppercase()) {
        return;
    }

    let chars: Vec<char> = raw.chars().collect();
    let mut part = String::new();
    let mut flush_part = |p: &mut String| {
        if !p.is_empty() {
            let lp = p.to_lowercase();
            if lp.chars().count() >= 2 && lp != lower_full {
                emit(&lp);
            }
            p.clear();
        }
    };

    for (idx, &ch) in chars.iter().enumerate() {
        if ch == '_' {
            flush_part(&mut part);
            continue;
        }
        if idx > 0 && !part.is_empty() {
            let prev = chars[idx - 1];
            let next_lower = chars.get(idx + 1).is_some_and(|n| n.is_lowercase());
            let camel_split = (prev.is_lowercase() && ch.is_uppercase())
                || (prev.is_uppercase() && ch.is_uppercase() && next_lower)
                || (prev.is_alphabetic() != ch.is_alphabetic());
            if camel_split {
                flush_part(&mut part);
            }
        }
        part.push(ch);
    }
    flush_part(&mut part);
}

fn is_cjk_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3040..=0x309F
            | 0x30A0..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0x20000..=0x2FA1F
    )
}

fn for_each_cjk_ngram(cjk_run: &str, emit: &mut impl FnMut(&str)) {
    let chars: Vec<char> = cjk_run.chars().collect();
    if chars.is_empty() {
        return;
    }
    let mut buf = String::with_capacity(8);
    for &c in &chars {
        buf.clear();
        buf.push(c);
        emit(&buf);
    }
    for pair in chars.windows(2) {
        buf.clear();
        buf.push(pair[0]);
        buf.push(pair[1]);
        emit(&buf);
    }
    if chars.len() >= 3 {
        emit(cjk_run);
    }
}

fn for_each_bm25_token(text: &str, mut emit: impl FnMut(&str)) {
    let mut run_start: Option<usize> = None;
    let mut cjk_start: Option<usize> = None;
    for (idx, ch) in text.char_indices() {
        if is_cjk_char(ch) {
            if let Some(s) = run_start.take() {
                for_each_ident_part(&text[s..idx], &mut emit);
            }
            if cjk_start.is_none() {
                cjk_start = Some(idx);
            }
        } else if ch.is_alphanumeric() || ch == '_' {
            if let Some(s) = cjk_start.take() {
                for_each_cjk_ngram(&text[s..idx], &mut emit);
            }
            if run_start.is_none() {
                run_start = Some(idx);
            }
        } else {
            if let Some(s) = run_start.take() {
                for_each_ident_part(&text[s..idx], &mut emit);
            }
            if let Some(s) = cjk_start.take() {
                for_each_cjk_ngram(&text[s..idx], &mut emit);
            }
        }
    }
    if let Some(s) = run_start {
        for_each_ident_part(&text[s..], &mut emit);
    }
    if let Some(s) = cjk_start {
        for_each_cjk_ngram(&text[s..], &mut emit);
    }
}

pub(crate) fn tokenize_bm25(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for_each_bm25_token(text, |tok| tokens.push(tok.to_string()));
    tokens
}

fn query_terms(query: &str) -> Vec<String> {
    let raw = tokenize_bm25(query);
    let filtered: Vec<String> = raw
        .iter()
        .filter(|t| !is_stopword(t))
        .cloned()
        .collect();
    let mut base = if filtered.is_empty() { raw } else { filtered };
    let mut seen = HashSet::new();
    base.retain(|t| seen.insert(t.clone()));
    base
}

fn find_chunk_breadcrumb(chunks: &[Chunk], line_1based: usize) -> Option<&str> {
    let pos = chunks.partition_point(|c| c.end_line < line_1based);
    let c = chunks.get(pos)?;
    if c.start_line <= line_1based && line_1based <= c.end_line && !c.breadcrumb.is_empty() {
        Some(c.breadcrumb.as_str())
    } else {
        None
    }
}

/// Extra bytes a query window may spend (within remaining hard budget) to finish a fenced code
/// sample instead of cutting inside an open fence.
const FENCE_CLOSE_SLACK: usize = 1_500;

fn line_span_bytes(lines: &[&str], lo: usize, hi: usize) -> usize {
    if lines.is_empty() || hi < lo || lo >= lines.len() {
        return 0;
    }
    let end = hi.min(lines.len() - 1);
    lines[lo..=end].iter().map(|l| l.len() + 1).sum()
}

fn fence_is_closed(text: &str) -> bool {
    let mut ft = FenceTracker::default();
    for line in text.lines() {
        ft.feed_line(line);
    }
    ft.closing_fence().is_none()
}

/// Ensures `lo..=hi` neither starts nor ends inside an open fenced code block:
/// - If `lo` lies inside a fence opened earlier at `open_lo < lo`, snaps `lo` back to `open_lo`.
/// - If `hi` lies inside an open fence, extends `hi` through the closing fence when the span fits
///   within `min(target_bytes + FENCE_CLOSE_SLACK, hard_cap_bytes)`; otherwise backs `hi` up to
///   the line before the fence opener (`open_i - 1`), or returns `None` when the window is
///   entirely inside an unclosable fence.
fn settle_fence_bounds(
    lines: &[&str],
    mut lo: usize,
    mut hi: usize,
    target_bytes: usize,
    hard_cap_bytes: usize,
) -> Option<(usize, usize)> {
    if lines.is_empty() || hi < lo || lo >= lines.len() || hard_cap_bytes == 0 {
        return None;
    }
    hi = hi.min(lines.len() - 1);
    let room = target_bytes
        .saturating_add(FENCE_CLOSE_SLACK)
        .min(hard_cap_bytes);

    let mut ft = FenceTracker::default();
    let mut open_at: Option<usize> = None;
    for (i, line) in lines.iter().enumerate().take(hi + 1) {
        let was_open = ft.closing_fence().is_some();
        ft.feed_line(line);
        let is_open = ft.closing_fence().is_some();
        if !was_open && is_open {
            open_at = Some(i);
        } else if was_open && !is_open {
            open_at = None;
        }
        if i + 1 == lo {
            lo = open_at.unwrap_or(lo);
        }
    }

    if ft.closing_fence().is_none() {
        while line_span_bytes(lines, lo, hi) > hard_cap_bytes && hi > lo {
            // Do not step `hi` backward into a closed fence.
            hi -= 1;
            let sub: String = lines[lo..=hi].join("\n");
            if !fence_is_closed(&sub) {
                // Step back to before that fence's opener.
                let mut f2 = FenceTracker::default();
                let mut inner_open = None;
                for (k, &l) in lines[lo..=hi].iter().enumerate() {
                    let w = f2.closing_fence().is_some();
                    f2.feed_line(l);
                    let cur = f2.closing_fence().is_some();
                    if !w && cur {
                        inner_open = Some(lo + k);
                    } else if w && !cur {
                        inner_open = None;
                    }
                }
                match inner_open {
                    Some(op) if op > lo => hi = op - 1,
                    _ => return None,
                }
            }
        }
        return (line_span_bytes(lines, lo, hi) <= hard_cap_bytes).then_some((lo, hi));
    }

    let open_i = open_at?;
    if open_i < lo {
        lo = open_i;
    }
    let mut scan = ft;
    let mut close_at = None;
    for (j, line) in lines.iter().enumerate().skip(hi + 1) {
        scan.feed_line(line);
        if scan.closing_fence().is_none() {
            close_at = Some(j);
            break;
        }
        if line_span_bytes(lines, lo, j) > room {
            break;
        }
    }
    if close_at.is_some_and(|end| line_span_bytes(lines, lo, end) <= room) {
        return close_at.map(|end| (lo, end));
    }
    if open_i <= lo {
        return None;
    }
    hi = open_i - 1;
    while line_span_bytes(lines, lo, hi) > hard_cap_bytes && hi > lo {
        hi -= 1;
    }
    if hi < lo || line_span_bytes(lines, lo, hi) > hard_cap_bytes {
        None
    } else {
        Some((lo, hi))
    }
}

/// Paragraph-aware window centered on the best matching line of `raw`, guaranteed UTF-8 and
/// code-fence safe without ever cutting inside an open fenced code block.
fn centered_snippet_with_bounds(
    raw: &str,
    terms: &[String],
    q_low: &str,
    target_bytes: usize,
    hard_cap_bytes: usize,
) -> (String, usize, usize) {
    let max_bytes = target_bytes.min(hard_cap_bytes);
    if max_bytes == 0 {
        return (String::new(), 0, 0);
    }
    let lines: Vec<&str> = raw.lines().collect();
    if lines.is_empty() {
        return (String::new(), 0, 0);
    }
    if raw.len() <= max_bytes && fence_is_closed(raw) {
        return (raw.to_string(), 0, lines.len().saturating_sub(1));
    }
    let lowers: Vec<String> = lines.iter().map(|l| l.to_lowercase()).collect();
    let mut base = vec![0i64; lines.len()];
    for (i, low) in lowers.iter().enumerate() {
        let mut score = 0i64;
        for t in terms {
            if low.contains(t.as_str()) {
                score += 3;
            }
        }
        if q_low.len() >= 3 && low.contains(q_low) {
            score += 5;
        }
        base[i] = score;
    }
    let any_match = base.iter().any(|&s| s > 0);
    let mut best = 0usize;
    let mut best_score = i64::MIN;
    for i in 0..lines.len() {
        if any_match && base[i] == 0 {
            continue;
        }
        let lo = i.saturating_sub(3);
        let hi = (i + 3).min(lines.len() - 1);
        let score: i64 = base[lo..=hi].iter().sum();
        if score > best_score {
            best_score = score;
            best = i;
        }
    }
    let mut lo = best;
    let mut hi = best;
    while lo > 0 && !lines[lo - 1].trim().is_empty() {
        lo -= 1;
    }
    while hi + 1 < lines.len() && !lines[hi + 1].trim().is_empty() {
        hi += 1;
    }
    let mut size: usize = lines[lo..=hi].iter().map(|l| l.len() + 1).sum();
    let mut expand_before = lo > 0;
    while size < max_bytes {
        if expand_before && lo > 0 {
            lo -= 1;
            size += lines[lo].len() + 1;
        } else if hi + 1 < lines.len() {
            hi += 1;
            size += lines[hi].len() + 1;
        } else if lo > 0 {
            lo -= 1;
            size += lines[lo].len() + 1;
        } else {
            break;
        }
        expand_before = !expand_before;
    }
    while size > max_bytes && (hi > best || lo < best) {
        if hi.saturating_sub(best) >= best.saturating_sub(lo) && hi > best {
            size = size.saturating_sub(lines[hi].len() + 1);
            hi -= 1;
        } else if lo < best {
            size = size.saturating_sub(lines[lo].len() + 1);
            lo += 1;
        } else {
            size = size.saturating_sub(lines[hi].len() + 1);
            hi -= 1;
        }
    }
    let Some((lo, hi)) = settle_fence_bounds(&lines, lo, hi, max_bytes, hard_cap_bytes) else {
        return (String::new(), 0, 0);
    };
    let window = lines[lo..=hi].join("\n");
    debug_assert!(fence_is_closed(&window));
    (window, lo, hi)
}

#[cfg(test)]
fn centered_snippet(
    raw: &str,
    terms: &[String],
    q_low: &str,
    target_bytes: usize,
    hard_cap_bytes: usize,
) -> String {
    centered_snippet_with_bounds(raw, terms, q_low, target_bytes, hard_cap_bytes).0
}

#[derive(Debug, Clone)]
pub enum JumpHint {
    Web { url: String, compact_only: bool },
    SpillFile {
        path: String,
        is_batch: bool,
        handle: Option<u64>,
        bytes: usize,
        lines: usize,
    },
    None,
}

fn format_jump_line(
    hint: &JumpHint,
    budget_bytes: usize,
    sample_range: Option<(usize, usize)>,
    sample_section: Option<&str>,
    is_json: bool,
) -> String {
    let (s, e) = sample_range.unwrap_or((1, 80));
    match hint {
        JumpHint::None => String::new(),
        JumpHint::Web { url, compact_only } => {
            let url = crate::web::hide_logins(url);
            if *compact_only || budget_bytes < 1_500 {
                if is_json {
                    "[re-run with --query \"...\" | --find \"...\"]".to_string()
                } else if let Some(sec) = sample_section {
                    format!("[re-run with --lines {s}-{e} | --section \"{sec}\" | --query \"...\"]")
                } else {
                    format!("[re-run with --lines {s}-{e} | --query \"...\"]")
                }
            } else if is_json {
                format!("[inspect with `fetch \"{url}\" --find \"...\"` or pipe to `jq`]")
            } else if let Some(sec) = sample_section {
                format!("[jump: `fetch \"{url}\" --lines {s}-{e}` | `--section \"{sec}\"` | `--query \"...\"`]")
            } else {
                format!("[jump: `fetch \"{url}\" --lines {s}-{e}` | `--query \"...\"`]")
            }
        }
        JumpHint::SpillFile {
            path,
            is_batch,
            handle,
            bytes,
            lines,
        } => {
            if *is_batch {
                if budget_bytes < 1_500 {
                    format!("[see batch spill L{s}-{e}]")
                } else {
                    format!("[see full batch file below (L{s}-{e})]")
                }
            } else if let Some(id) = handle {
                crate::ledger::format_spill_footer(*id, *bytes, *lines, s, path)
            } else if is_json {
                format!("[full output saved to: {path} — inspect with `jq` / `rg`]")
            } else {
                format!("[full output saved to: {path} — inspect with `slice <path>:{s}-{e}` or `rg`]")
            }
        }
    }
}

fn format_section_index(
    chunks: &[Chunk],
    excluded_starts: &HashSet<usize>,
    line_offset: usize,
    max_bytes: usize,
) -> String {
    if max_bytes < 48 || chunks.is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    let mut used = "Unshown: ".len();
    for c in chunks {
        if c.heading.is_empty() || c.is_boilerplate || excluded_starts.contains(&c.start_line) {
            continue;
        }
        let s = c.start_line + line_offset;
        let e = c.end_line + line_offset;
        let item = format!("L{s}-{e} {}", c.heading);
        let sep = if parts.is_empty() { 0 } else { 3 };
        if used + sep + item.len() > max_bytes {
            break;
        }
        used += sep + item.len();
        parts.push(item);
        if parts.len() >= 8 {
            break;
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("Unshown: {}", parts.join(" | "))
    }
}

pub(crate) fn extract_query_chunks(
    text: &str,
    query: &str,
    budget_bytes: usize,
    kind_hint: Option<&str>,
    line_offset: usize,
    jump_hint: &JumpHint,
) -> String {
    extract_query_chunks_with_structure(
        text,
        query,
        budget_bytes,
        kind_hint,
        line_offset,
        jump_hint,
        None,
    )
}

/// `extract_query_chunks` reusing a cached structure built for exactly `text`
/// with the `md` hint; any mismatch falls back to a fresh analyze.
pub(crate) fn extract_query_chunks_with_structure(
    text: &str,
    query: &str,
    budget_bytes: usize,
    kind_hint: Option<&str>,
    line_offset: usize,
    jump_hint: &JumpHint,
    structure: Option<&CachedStructure>,
) -> String {
    let structure = md_structure_for(structure, text, kind_hint);
    let owned_profile;
    let owned_sub_chunks;
    let (kind, base_chunks, sub_chunks): (DocKind, &[Chunk], &[Chunk]) = match structure {
        Some(s) => (s.kind, &s.chunks, &s.sub_chunks),
        None => {
            owned_profile = DocProfile::analyze(text, kind_hint, true);
            owned_sub_chunks = split_for_bm25(text, &owned_profile.chunks);
            (owned_profile.kind, &owned_profile.chunks, &owned_sub_chunks)
        }
    };
    let terms = query_terms(query);

    if sub_chunks.is_empty() || terms.is_empty() {
        let mut res = format!("[no searchable query terms for '{query}']\n");
        if budget_bytes > 0 {
            let rem = budget_bytes.saturating_sub(res.len());
            if rem > 0 {
                res.push_str(&smart_digest_with_structure(
                    text,
                    rem,
                    kind_hint,
                    line_offset,
                    jump_hint,
                    structure,
                ));
            }
            return truncate_utf8_fence_safe(&res, budget_bytes);
        }
        return res;
    }

    let n_docs = sub_chunks.len() as f64;
    let k_terms = terms.len();
    let term_index: HashMap<&str, usize> = terms
        .iter()
        .enumerate()
        .map(|(i, t)| (t.as_str(), i))
        .collect();
    // Sparse query-only BM25 accumulator: O(k + total_hits) memory, zero per-chunk HashMaps,
    // and bit-exact floating-point parity with full-vocab BM25.
    let mut chunk_hits: Vec<(Vec<(usize, f64)>, usize)> = Vec::with_capacity(sub_chunks.len());
    let mut df: Vec<usize> = vec![0; k_terms];
    let mut scratch_tf: Vec<f64> = vec![0.0; k_terms];
    let mut touched: Vec<usize> = Vec::new();
    let mut total_len = 0usize;

    for c in sub_chunks {
        let mut body_count = 0usize;
        for_each_bm25_token(&text[c.byte_start..c.byte_end], |tok| {
            body_count += 1;
            if let Some(&ti) = term_index.get(tok) {
                if scratch_tf[ti] == 0.0 {
                    touched.push(ti);
                }
                scratch_tf[ti] += 1.0;
            }
        });
        let doc_len = body_count.max(1);
        total_len += doc_len;
        if !c.breadcrumb.is_empty() {
            for_each_bm25_token(&c.breadcrumb, |tok| {
                if let Some(&ti) = term_index.get(tok) {
                    if scratch_tf[ti] == 0.0 {
                        touched.push(ti);
                    }
                    scratch_tf[ti] += 2.5;
                }
            });
        }
        // Sort touched indices so f64 summation matches original `for term in &terms` order.
        touched.sort_unstable();
        let mut sparse = Vec::with_capacity(touched.len());
        for ti in touched.drain(..) {
            df[ti] += 1;
            sparse.push((ti, scratch_tf[ti]));
            scratch_tf[ti] = 0.0;
        }
        chunk_hits.push((sparse, doc_len));
    }

    let avg_len = (total_len as f64 / n_docs).max(1.0);
    let q_low = query.trim().to_lowercase();
    let mut scored: Vec<(usize, f64)> = Vec::with_capacity(sub_chunks.len());

    for (idx, (sparse, doc_len)) in chunk_hits.iter().enumerate() {
        if sparse.is_empty() {
            continue;
        }
        let mut score = 0.0f64;
        for &(ti, tf) in sparse {
            let term_df = df[ti].max(1) as f64;
            let idf = ((n_docs - term_df + 0.5) / (term_df + 0.5) + 1.0).ln().max(0.1);
            let k1 = 1.2;
            let b = 0.75;
            let denom = tf + k1 * (1.0 - b + b * (*doc_len as f64 / avg_len));
            score += idf * (tf * (k1 + 1.0)) / denom;
        }
        if score > 0.0 {
            if q_low.len() >= 3
                && text[sub_chunks[idx].byte_start..sub_chunks[idx].byte_end]
                    .to_lowercase()
                    .contains(&q_low)
            {
                score += 2.0;
            }
            if sub_chunks[idx].is_boilerplate {
                score *= 0.65;
            }
            scored.push((idx, score));
        }
    }

    if scored.is_empty() {
        let header = format!("[no matches for query '{query}' — showing document map]\n");
        let digest = smart_digest_with_structure(
            text,
            if budget_bytes == 0 {
                4096
            } else {
                budget_bytes.saturating_sub(header.len()).max(128)
            },
            kind_hint,
            line_offset,
            jump_hint,
            structure,
        );
        let out = format!("{header}{digest}");
        return if budget_bytes > 0 {
            truncate_utf8_fence_safe(&out, budget_bytes)
        } else {
            out
        };
    }

    scored.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| sub_chunks[a.0].start_line.cmp(&sub_chunks[b.0].start_line))
    });

    let eff_budget = if budget_bytes == 0 { 12_000 } else { budget_bytes };
    let jump_str = format_jump_line(jump_hint, eff_budget, None, None, kind == DocKind::Json);
    let reserved_footer = jump_str.len() + 260;
    let body_budget = eff_budget.saturating_sub(reserved_footer).max(eff_budget / 2);

    let mut chosen_indices = Vec::new();
    let mut used_bytes = 0usize;
    for &(idx, _) in &scored {
        let c = &sub_chunks[idx];
        let raw_slice = text[c.byte_start..c.byte_end].trim();
        let hdr_len = c.breadcrumb.len() + 32;
        if chosen_indices.is_empty() {
            chosen_indices.push(idx);
            used_bytes += (raw_slice.len() + hdr_len).min(body_budget);
        } else if used_bytes + raw_slice.len() + hdr_len + 4 <= body_budget {
            chosen_indices.push(idx);
            used_bytes += raw_slice.len() + hdr_len + 4;
        }
        if chosen_indices.len() >= 8 {
            break;
        }
    }

    // Re-sort top-K hits into document reading order
    chosen_indices.sort_unstable_by_key(|&idx| sub_chunks[idx].start_line);

    let mut excluded = HashSet::new();
    let mut out = String::new();
    let per_hit_fallback_cap = body_budget.max(180);
    let mut emitted_hits = 0usize;

    for &idx in &chosen_indices {
        let sep = if emitted_hits > 0 { "\n---\n" } else { "" };
        let c = &sub_chunks[idx];
        let raw_slice_full = &text[c.byte_start..c.byte_end];
        let trimmed_lead_lines = raw_slice_full
            .len()
            .saturating_sub(raw_slice_full.trim_start().len());
        let leading_newlines = raw_slice_full[..trimmed_lead_lines]
            .bytes()
            .filter(|&b| b == b'\n')
            .count();
        let raw_slice = raw_slice_full.trim();
        let est_s = c.start_line + line_offset;
        let est_e = c.end_line + line_offset;
        let est_tag_len = if c.breadcrumb.is_empty() {
            format!("[in: L{est_s}-{est_e}]\n").len() + 4
        } else {
            format!("[in: {} (L{est_s}-{est_e})]\n", c.breadcrumb).len() + 4
        };
        let overhead = out.len() + sep.len() + est_tag_len;
        let avail = eff_budget
            .saturating_sub(overhead + jump_str.len() + 32)
            .min(per_hit_fallback_cap);
        let hard_cap = eff_budget.saturating_sub(overhead + 1);
        if avail == 0 || hard_cap == 0 {
            break;
        }
        let (snippet, rel_lo, rel_hi) =
            centered_snippet_with_bounds(raw_slice, &terms, &q_low, avail, hard_cap);
        if snippet.trim().is_empty() {
            continue;
        }
        let s = c.start_line + leading_newlines + rel_lo + line_offset;
        let e = c.start_line + leading_newlines + rel_hi + line_offset;
        let tag = if c.breadcrumb.is_empty() {
            format!("[in: L{s}-{e}]\n")
        } else {
            format!("[in: {} (L{s}-{e})]\n", c.breadcrumb)
        };
        excluded.insert(c.start_line);
        out.push_str(sep);
        out.push_str(&tag);
        out.push_str(snippet.trim_end_matches('\n'));
        out.push('\n');
        emitted_hits += 1;
    }

    if emitted_hits == 0 {
        let digest = smart_digest_with_structure(
            text,
            eff_budget,
            kind_hint,
            line_offset,
            jump_hint,
            structure,
        );
        return if budget_bytes > 0 && digest.len() > budget_bytes {
            truncate_utf8_fence_safe(&digest, budget_bytes)
        } else {
            digest
        };
    }

    let rem_space = eff_budget.saturating_sub(out.len() + jump_str.len() + 8);
    let index_line = format_section_index(base_chunks, &excluded, line_offset, rem_space);
    if !index_line.is_empty() {
        out.push('\n');
        out.push_str(&index_line);
    }
    if !jump_str.is_empty() && out.len() + jump_str.len() + 2 <= eff_budget {
        out.push('\n');
        out.push_str(&jump_str);
    }

    if budget_bytes > 0 && out.len() > budget_bytes {
        truncate_utf8_fence_safe(&out, budget_bytes)
    } else {
        out
    }
}

#[cfg(test)]
pub(crate) fn extract_find_with_breadcrumbs(
    text: &str,
    pattern: &str,
    line_offset: usize,
) -> Result<String, (i32, String)> {
    extract_find_with_breadcrumbs_cached(text, pattern, line_offset, None)
}

/// `--find` with breadcrumbs, reusing the cached no-hint find map when it was
/// built for exactly `text`; otherwise builds it fresh as before caching.
pub(crate) fn extract_find_with_breadcrumbs_cached(
    text: &str,
    pattern: &str,
    line_offset: usize,
    structure: Option<&CachedStructure>,
) -> Result<String, (i32, String)> {
    let matcher = RegexMatcherBuilder::new()
        .case_insensitive(true)
        .build(pattern)
        .map_err(|e| (2, format!("fetch --find: invalid regex '{pattern}': {e}")))?;

    let owned_chunks;
    let chunks: &[Chunk] = match structure
        .filter(|s| s.applies_to(text))
        .and_then(|s| s.find_chunks.as_deref())
    {
        Some(f) => f,
        None => {
            owned_chunks = parse_chunks(text, classify_doc(text, None));
            &owned_chunks
        }
    };
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return Ok(format!("[no matches for '{pattern}']"));
    }

    let mut windows: Vec<(usize, usize)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if matcher.is_match(line.as_bytes()).unwrap_or(false) {
            let lo = idx.saturating_sub(2);
            let hi = (idx + 2).min(lines.len() - 1);
            if let Some(last) = windows.last_mut() {
                if lo <= last.1 + 1 {
                    last.1 = last.1.max(hi);
                    continue;
                }
            }
            windows.push((lo, hi));
        }
    }

    if windows.is_empty() {
        return Ok(format!("[no matches for '{pattern}']"));
    }

    let mut out = String::new();
    for (pos, (lo, hi)) in windows.into_iter().enumerate() {
        if pos > 0 {
            out.push_str("\n---\n");
        }
        let s = lo + 1 + line_offset;
        let e = hi + 1 + line_offset;
        if let Some(bc) = find_chunk_breadcrumb(chunks, lo + 1) {
            out.push_str(&format!("[in: {bc} (L{s}-{e})]\n"));
        } else {
            out.push_str(&format!("[in: L{s}-{e}]\n"));
        }
        for line in &lines[lo..=hi] {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

// ============================================================================
// 4. Unified Budget-Adaptive `smart_digest` (Zoom 0-3 + 4 Detectors)
// ============================================================================

fn json_skeleton(val: &Value, depth: usize) -> Value {
    const MAX_DEPTH: usize = 4;
    const MAX_KEYS: usize = 12;
    const MAX_STR_BYTES: usize = 80;

    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
        Value::String(s) => {
            if s.len() <= MAX_STR_BYTES {
                Value::String(s.clone())
            } else {
                let cut = output::floor_char_boundary(s, MAX_STR_BYTES - 1);
                Value::String(format!("{}…", &s[..cut]))
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                return Value::Array(Vec::new());
            }
            if depth >= MAX_DEPTH {
                return Value::String(format!("[array: {} items]", arr.len()));
            }
            let sample_count = if arr[0].is_object() || arr[0].is_array() { 1 } else { arr.len().min(3) };
            let mut out: Vec<Value> = arr[..sample_count]
                .iter()
                .map(|item| json_skeleton(item, depth + 1))
                .collect();
            if arr.len() > sample_count {
                out.push(Value::String(format!("… (+{} more items)", arr.len() - sample_count)));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            if depth >= MAX_DEPTH {
                return Value::String(format!("{{object: {} keys}}", map.len()));
            }
            let mut out = Map::new();
            for (k, v) in map.iter().take(MAX_KEYS) {
                out.insert(k.clone(), json_skeleton(v, depth + 1));
            }
            if map.len() > MAX_KEYS {
                out.insert(
                    "…".to_string(),
                    Value::String(format!("+{} more keys", map.len() - MAX_KEYS)),
                );
            }
            Value::Object(out)
        }
    }
}

fn digest_json(
    text: &str,
    budget_bytes: usize,
    jump_hint: &JumpHint,
    pre_parsed: Option<&Value>,
    json_parse_attempted: bool,
) -> String {
    let trimmed = text.trim();
    let total_bytes = text.len();
    let total_lines = text.lines().count().max(1);
    let jump = format_jump_line(jump_hint, budget_bytes, None, None, true);

    let owned_val = if pre_parsed.is_none() && !json_parse_attempted {
        serde_json::from_str::<Value>(trimmed).ok()
    } else {
        None
    };
    if let Some(val) = pre_parsed.or(owned_val.as_ref()) {
        let shape = match val {
            Value::Array(a) => format!("array({} items)", a.len()),
            Value::Object(m) => format!("object({} keys)", m.len()),
            _ => "value".to_string(),
        };
        let skel = json_skeleton(val, 0);
        let pretty = serde_json::to_string_pretty(&skel).unwrap_or_else(|_| skel.to_string());
        let hdr = format!("[json {shape} · {total_bytes}B, {total_lines} lines]\n");
        let footer = if jump.is_empty() {
            String::new()
        } else {
            format!("\n{jump}")
        };
        return output::BudgetFrame {
            header: &hdr,
            body: &pretty,
            footer: &footer,
        }
        .render(budget_bytes, output::CutMode::Head);
    }

    // Try NDJSON
    let lines: Vec<&str> = trimmed.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() >= 2 {
        if let Ok(first_v) = serde_json::from_str::<Value>(lines[0].trim()) {
            let skel = json_skeleton(&first_v, 0);
            let p1 = serde_json::to_string_pretty(&skel).unwrap_or_default();
            let hdr = format!("[ndjson: {} records · {total_bytes}B]\nfirst record:\n", lines.len());
            let mut body = hdr + &p1;
            if let Ok(last_v) = serde_json::from_str::<Value>(lines.last().unwrap().trim()) {
                let sk_last = json_skeleton(&last_v, 0);
                let plast = serde_json::to_string(&sk_last).unwrap_or_default();
                body.push_str(&format!("\nlast record: {plast}"));
            }
            let footer = if jump.is_empty() {
                String::new()
            } else {
                format!("\n{jump}")
            };
            return output::BudgetFrame {
                header: "",
                body: &body,
                footer: &footer,
            }
            .render(budget_bytes, output::CutMode::Head);
        }
    }

    // Truncated / malformed JSON fallback
    let hdr = format!("[json preview · {total_bytes}B (incomplete or invalid JSON)]\n");
    let footer = if jump.is_empty() {
        String::new()
    } else {
        format!("\n{jump}")
    };
    output::BudgetFrame {
        header: &hdr,
        body: trimmed,
        footer: &footer,
    }
    .render(budget_bytes, output::CutMode::Head)
}

fn digest_table(text: &str, budget_bytes: usize, line_offset: usize, jump_hint: &JumpHint) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let jump = format_jump_line(
        jump_hint,
        budget_bytes,
        Some((1 + line_offset, total.min(40) + line_offset)),
        None,
        false,
    );
    if total == 0 {
        return String::new();
    }

    let mut out = format!("[table: {total} rows]\n");
    let header_end = if total >= 2 && lines[1].trim().starts_with('|') && lines[1].contains("---") {
        2
    } else {
        1
    };
    for l in &lines[..header_end] {
        out.push_str(l);
        out.push('\n');
    }

    let tail_row = lines.last().copied().unwrap_or("");
    let reserve = tail_row.len() + jump.len() + 64;
    let body_cap = budget_bytes.saturating_sub(reserve);
    let mut kept_rows = header_end;
    for l in lines.iter().take(total.saturating_sub(1)).skip(header_end) {
        if kept_rows - header_end >= 8 || out.len() + l.len() + 1 > body_cap {
            break;
        }
        out.push_str(l);
        out.push('\n');
        kept_rows += 1;
    }

    let omitted = total.saturating_sub(kept_rows + 1);
    if omitted > 0 {
        out.push_str(&format!(
            "... (+{omitted} rows omitted; lines L{}-L{}) ...\n",
            kept_rows + 1 + line_offset,
            total.saturating_sub(1) + line_offset
        ));
    }
    if total > kept_rows {
        out.push_str(tail_row);
        out.push('\n');
    }
    if !jump.is_empty() {
        out.push_str(&jump);
    }
    truncate_utf8_fence_safe(&out, budget_bytes)
}

#[derive(Clone, Copy)]
struct DiagBlock {
    start_idx: usize,
    end_idx: usize,
}

fn is_error_pre_context(raw_line: &str) -> bool {
    let tr = raw_line.trim();
    tr.starts_with(">   ")
        || tr.starts_with("● ")
        || (tr.starts_with("____") && tr.ends_with("____"))
        || (tr.starts_with("---- ") && tr.ends_with(" stdout ----"))
}

fn is_error_continuation(raw_line: &str) -> bool {
    let tr = raw_line.trim();
    if tr.is_empty() || output::is_build_chatter(tr) || output::is_passing_test_line(tr) {
        return false;
    }
    if raw_line.starts_with('\t')
        || raw_line.starts_with("  ")
        || (raw_line.starts_with(' ') && tr.starts_with(['|', '-', '>', '^', '~', '=']))
    {
        return true;
    }
    if tr.starts_with('|')
        || tr.starts_with("-->")
        || tr.starts_with("= note:")
        || tr.starts_with("= help:")
        || tr.starts_with("note:")
        || tr.starts_with("help:")
        || tr.starts_with("hint:")
        || tr.starts_with("E   ")
        || tr.starts_with(">   ")
        || tr.starts_with("→ ")
        || tr.starts_with("❯ ")
        || tr.starts_with("goroutine ")
        || tr.starts_with("at ")
        || tr.starts_with("File \"")
        || tr.starts_with("Caused by:")
        || tr.starts_with("Expected:")
        || tr.starts_with("Received:")
        || tr.starts_with("left:")
        || tr.starts_with("right:")
        || tr.starts_with("详情")
        || tr.starts_with("原因")
        || tr.starts_with("堆栈")
    {
        return true;
    }
    tr.split_once('|').is_some_and(|(lhs, _)| {
        let lhs_t = lhs.trim();
        !lhs_t.is_empty() && lhs_t.bytes().all(|b| b.is_ascii_digit())
    })
}

fn merge_overlapping_blocks(mut blocks: Vec<DiagBlock>) -> Vec<DiagBlock> {
    if blocks.len() <= 1 {
        return blocks;
    }
    blocks.sort_by_key(|b| (b.start_idx, b.end_idx));
    let mut merged: Vec<DiagBlock> = Vec::with_capacity(blocks.len());
    for b in blocks {
        if let Some(prev) = merged.last_mut() {
            if b.start_idx <= prev.end_idx {
                prev.end_idx = prev.end_idx.max(b.end_idx);
                continue;
            }
        }
        merged.push(b);
    }
    merged
}

fn extract_diagnostic_blocks_with_signals(
    lines: &[&str],
    line_signals: Option<&[u8]>,
) -> (Vec<DiagBlock>, Vec<DiagBlock>, usize) {
    let mut raw_errors: Vec<DiagBlock> = Vec::new();
    let mut raw_warn_indices: Vec<usize> = Vec::new();
    let mut folded_progress = 0usize;
    let mut lower_buf = String::with_capacity(256);

    let signal_for = |idx: usize, tr: &str, lbuf: &mut String| -> (bool, output::SignalLevel) {
        if let Some(sigs) = line_signals {
            if let Some(&b) = sigs.get(idx) {
                if b != SIG_UNCOMPUTED {
                    let chatter = (b & SIG_CHATTER_OR_PASS) != 0;
                    let level = if (b & SIG_ERROR) != 0 {
                        output::SignalLevel::Error
                    } else if (b & SIG_WARNING) != 0 {
                        output::SignalLevel::Warning
                    } else {
                        output::SignalLevel::None
                    };
                    return (chatter, level);
                }
            }
        }
        let sig = output::analyze_signal_line_with_buf(tr, lbuf);
        (sig.is_chatter_or_pass, sig.level)
    };

    let mut i = 0usize;
    while i < lines.len() {
        let tr = lines[i].trim();
        let (is_chatter, level) = signal_for(i, tr, &mut lower_buf);
        if is_chatter {
            folded_progress += 1;
            i += 1;
            continue;
        }
        match level {
            output::SignalLevel::Error => {
                let mut start = i;
                if i > 0
                    && raw_errors.last().is_none_or(|prev| i - 1 > prev.end_idx)
                    && is_error_pre_context(lines[i - 1])
                {
                    start = i - 1;
                } else if i >= 2
                    && lines[i - 1].trim().is_empty()
                    && raw_errors.last().is_none_or(|prev| i - 2 > prev.end_idx)
                    && is_error_pre_context(lines[i - 2])
                {
                    start = i - 2;
                }
                lower_buf.clear();
                lower_buf.push_str(tr);
                lower_buf.make_ascii_lowercase();
                let is_panic_header = lower_buf.contains("panicked at");
                let is_trace_header = is_panic_header
                    || lower_buf.contains("traceback")
                    || lower_buf.contains("stack trace")
                    || lower_buf.contains("thread '")
                    || lower_buf.starts_with("panic:")
                    || lower_buf.starts_with("goroutine ")
                    || lower_buf.contains("exception in thread");
                let mut end = i;
                let mut saw_indented = false;
                let max_cont = if is_trace_header { 64 } else { 14 };
                let limit = (i + max_cont).min(lines.len());
                let mut next = i + 1;
                while next < limit {
                    let nline = lines[next];
                    let ntr = nline.trim();
                    if ntr.is_empty() {
                        break;
                    }
                    let (n_chatter, n_level) = signal_for(next, ntr, &mut lower_buf);
                    if n_chatter {
                        break;
                    }
                    if is_error_continuation(nline) {
                        if nline.starts_with([' ', '\t']) {
                            saw_indented = true;
                        }
                        end = next;
                        next += 1;
                        continue;
                    }
                    // Rust 1.73+ prints panic messages and assertion diffs on unindented lines
                    // immediately following `thread '...' panicked at ...:` until the next blank line.
                    if is_panic_header
                        && !ntr.starts_with("---- ")
                        && !ntr.starts_with("test result:")
                        && ntr != "failures:"
                        && n_level != output::SignalLevel::Warning
                    {
                        end = next;
                        next += 1;
                        continue;
                    }
                    // Closing unindented exception line right after an indented traceback frame.
                    if is_trace_header
                        && saw_indented
                        && !nline.starts_with([' ', '\t'])
                        && (ntr.contains(':') || n_level == output::SignalLevel::Error)
                    {
                        end = next;
                    }
                    break;
                }
                raw_errors.push(DiagBlock {
                    start_idx: start,
                    end_idx: end,
                });
                i = end + 1;
            }
            output::SignalLevel::Warning => {
                raw_warn_indices.push(i);
                i += 1;
            }
            output::SignalLevel::None => {
                i += 1;
            }
        }
    }

    let error_blocks = merge_overlapping_blocks(raw_errors);

    let mut raw_warnings: Vec<DiagBlock> = Vec::new();
    for wi in raw_warn_indices {
        if error_blocks
            .iter()
            .any(|b| wi >= b.start_idx && wi <= b.end_idx)
        {
            continue;
        }
        let mut end = wi;
        let limit = (wi + 20).min(lines.len());
        let mut next = wi + 1;
        while next < limit {
            if error_blocks
                .iter()
                .any(|b| next >= b.start_idx && next <= b.end_idx)
            {
                break;
            }
            let nline = lines[next];
            let ntr = nline.trim();
            if ntr.is_empty() {
                break;
            }
            let (n_chatter, n_level) = signal_for(next, ntr, &mut lower_buf);
            if n_chatter || n_level != output::SignalLevel::None {
                break;
            }
            if is_error_continuation(nline) {
                end = next;
                next += 1;
            } else {
                break;
            }
        }
        raw_warnings.push(DiagBlock {
            start_idx: wi,
            end_idx: end,
        });
    }
    let warning_blocks = merge_overlapping_blocks(raw_warnings);

    (error_blocks, warning_blocks, folded_progress)
}

fn truncate_diag_line_utf8(line: &str, max_bytes: usize) -> String {
    let clean = line.trim_end_matches(['\r', ' ', '\t']);
    if max_bytes == 0 {
        return String::new();
    }
    if clean.len() <= max_bytes {
        return clean.to_string();
    }
    if max_bytes <= 3 {
        return output::fit_utf8_fence_safe(clean, max_bytes, output::CutMode::Head);
    }
    output::BudgetFrame {
        header: "",
        body: clean,
        footer: "…",
    }
    .render(max_bytes, output::CutMode::Head)
}

fn format_diag_block(
    lines: &[&str],
    block: &DiagBlock,
    line_offset: usize,
    max_line_bytes: usize,
) -> String {
    let mut s = format!(
        "L{}: {}\n",
        block.start_idx + 1 + line_offset,
        truncate_diag_line_utf8(lines[block.start_idx], max_line_bytes)
    );
    let tail_end = block.end_idx.min(lines.len().saturating_sub(1));
    if block.start_idx < tail_end {
        for &line in &lines[(block.start_idx + 1)..=tail_end] {
            s.push_str(&truncate_diag_line_utf8(line, max_line_bytes));
            s.push('\n');
        }
    }
    s
}

fn format_diagnostic_blocks_budgeted(
    blocks: &[DiagBlock],
    lines: &[&str],
    line_offset: usize,
    budget: usize,
    label: &str,
) -> (String, usize, usize) {
    if blocks.is_empty() || budget < 24 {
        return (String::new(), blocks.len(), 0);
    }
    let max_line_bytes = (budget / 2).clamp(160, 480);

    // Fast path: emit all blocks in document order if they fit within `budget`.
    let mut all_out = String::new();
    let mut all_fit = true;
    let mut max_end = 0usize;
    for b in blocks {
        let formatted = format_diag_block(lines, b, line_offset, max_line_bytes);
        if all_out.len() + formatted.len() > budget {
            all_fit = false;
            break;
        }
        all_out.push_str(&formatted);
        max_end = max_end.max(b.end_idx);
    }
    if all_fit {
        return (all_out, 0, max_end);
    }

    if blocks.len() == 1 {
        let formatted = format_diag_block(lines, &blocks[0], line_offset, max_line_bytes);
        if formatted.len() > budget && formatted.lines().count() > 6 && budget >= 160 {
            let mut cut = output::truncate_head_tail_strict(&formatted, budget.saturating_sub(1), "");
            if !cut.is_empty() && !cut.ends_with('\n') && cut.len() < budget {
                cut.push('\n');
            }
            return (cut, 0, blocks[0].end_idx);
        }
        let mut cut = truncate_utf8_fence_safe(&formatted, budget.saturating_sub(1));
        if !cut.is_empty() && !cut.ends_with('\n') && cut.len() < budget {
            cut.push('\n');
        }
        return (cut, 0, blocks[0].end_idx);
    }

    let marker_reserve = 44usize;
    if budget <= marker_reserve + 32 {
        let formatted = format_diag_block(lines, &blocks[0], line_offset, max_line_bytes);
        let mut cut = truncate_utf8_fence_safe(&formatted, budget.saturating_sub(1));
        if !cut.is_empty() && !cut.ends_with('\n') && cut.len() < budget {
            cut.push('\n');
        }
        return (cut, blocks.len().saturating_sub(1), blocks[0].end_idx);
    }

    let usable = budget.saturating_sub(marker_reserve);
    let head_budget = (usable * 55) / 100;

    let mut head_str = String::new();
    let mut head_cnt = 0usize;
    let mut max_emitted_end = 0usize;
    while head_cnt < blocks.len() - 1 {
        let formatted = format_diag_block(lines, &blocks[head_cnt], line_offset, max_line_bytes);
        if head_str.len() + formatted.len() > head_budget {
            break;
        }
        head_str.push_str(&formatted);
        max_emitted_end = max_emitted_end.max(blocks[head_cnt].end_idx);
        head_cnt += 1;
    }
    if head_cnt == 0 {
        let formatted = format_diag_block(lines, &blocks[0], line_offset, max_line_bytes);
        head_str = truncate_utf8_fence_safe(&formatted, head_budget.saturating_sub(1));
        if !head_str.is_empty() && !head_str.ends_with('\n') {
            head_str.push('\n');
        }
        max_emitted_end = blocks[0].end_idx;
        head_cnt = 1;
    }

    let tail_budget = budget.saturating_sub(head_str.len() + marker_reserve);
    let mut tail_items: Vec<(usize, String)> = Vec::new();
    let mut tail_used = 0usize;
    for idx in (head_cnt..blocks.len()).rev() {
        let formatted = format_diag_block(lines, &blocks[idx], line_offset, max_line_bytes);
        if tail_used + formatted.len() > tail_budget {
            break;
        }
        tail_used += formatted.len();
        tail_items.push((idx, formatted));
    }
    if tail_items.is_empty() && head_cnt < blocks.len() && tail_budget >= 24 {
        let last_idx = blocks.len() - 1;
        let formatted = format_diag_block(lines, &blocks[last_idx], line_offset, max_line_bytes);
        let mut cut = truncate_utf8_fence_safe(&formatted, tail_budget.saturating_sub(1));
        if !cut.is_empty() && !cut.ends_with('\n') && cut.len() < tail_budget {
            cut.push('\n');
        }
        if !cut.is_empty() {
            tail_items.push((last_idx, cut));
        }
    }
    tail_items.reverse();

    let omitted = blocks.len().saturating_sub(head_cnt + tail_items.len());
    let mut out = head_str;
    if omitted > 0 {
        out.push_str(&format!("... [{omitted} {label} block(s) omitted] ...\n"));
    }
    for (idx, s) in tail_items {
        out.push_str(&s);
        max_emitted_end = max_emitted_end.max(blocks[idx].end_idx);
    }
    if out.len() > budget {
        out = truncate_utf8_fence_safe(&out, budget);
    }
    (out, omitted, max_emitted_end)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct BuildLogPolicy {
    pub exit_failed: bool,
    pub preserve_warnings: bool,
    pub force_fold_warnings: bool,
}

fn is_in_blocks(idx: usize, blocks: &[DiagBlock]) -> bool {
    blocks
        .iter()
        .any(|b| idx >= b.start_idx && idx <= b.end_idx)
}

fn digest_build_log_with_profile(
    profile: &DocProfile<'_>,
    text: &str,
    budget_bytes: usize,
    line_offset: usize,
    jump_hint: &JumpHint,
    policy: BuildLogPolicy,
) -> String {
    let folded = output::fold_compact(text);
    let total_lines = profile.total_lines.max(1);
    let jump = format_jump_line(
        jump_hint,
        budget_bytes,
        Some((total_lines.saturating_sub(60).max(1) + line_offset, total_lines + line_offset)),
        None,
        false,
    );
    if !policy.force_fold_warnings && folded.len() + jump.len() + 2 <= budget_bytes {
        return if jump.is_empty() {
            folded
        } else if folded.ends_with('\n') {
            format!("{folded}{jump}")
        } else {
            format!("{folded}\n{jump}")
        };
    }

    let lines = profile.trimmed_lines();
    let (error_blocks, warning_blocks, folded_progress) =
        extract_diagnostic_blocks_with_signals(&lines, Some(&profile.line_signals));

    let mut out = format!(
        "[build/test log: {} lines, {} folded progress, {} error block(s), {} warning(s)]\n",
        lines.len(),
        folded_progress,
        error_blocks.len(),
        warning_blocks.len()
    );

    let show_warnings_inline = if error_blocks.is_empty() {
        // Anti-collapse guard: never hide warnings on warning-audit commands (clippy/--warnings)
        // or when exit != 0 failed with 0 error blocks (e.g. `-D warnings`, `--max-warnings=0`).
        policy.preserve_warnings || policy.exit_failed
    } else {
        // When errors/failures exist, errors come first (~85% of budget); only show warnings
        // inline if explicitly auditing warnings AND all errors fit with spare room.
        policy.preserve_warnings
    };

    let folded_warn_note = if !warning_blocks.is_empty() && !show_warnings_inline {
        format!(
            "[{} warning(s) folded — re-run with clippy/--warnings or inspect spill file]\n",
            warning_blocks.len()
        )
    } else {
        String::new()
    };

    let diag_start_len = out.len();
    let avail = budget_bytes.saturating_sub(out.len() + folded_warn_note.len() + jump.len() + 16);
    let errors_reach_eof = error_blocks
        .last()
        .is_some_and(|b| b.end_idx + 1 >= lines.len());
    let tail_budget = if !error_blocks.is_empty() {
        if errors_reach_eof {
            0
        } else if budget_bytes < 900 {
            (avail * 15 / 100).min(100)
        } else {
            (avail * 15 / 100).clamp(100, 420)
        }
    } else if show_warnings_inline && !warning_blocks.is_empty() {
        (avail * 15 / 100).clamp(80, 320)
    } else {
        (avail / 2).max(140).min(avail)
    };
    let diag_budget = avail.saturating_sub(tail_budget);

    let mut err_omitted = 0usize;
    let mut max_emitted_err_end_idx = 0usize;
    if !error_blocks.is_empty() && diag_budget >= 32 {
        let (err_str, omitted, max_end) = format_diagnostic_blocks_budgeted(
            &error_blocks,
            &lines,
            line_offset,
            diag_budget,
            "error",
        );
        out.push_str(&err_str);
        err_omitted = omitted;
        max_emitted_err_end_idx = max_end;
    }

    let mut warnings_folded = false;
    if !warning_blocks.is_empty() {
        if show_warnings_inline && (error_blocks.is_empty() || err_omitted == 0) {
            let warn_rem = (diag_start_len + diag_budget).saturating_sub(out.len());
            if warn_rem >= 48 {
                let (warn_str, _, _) = format_diagnostic_blocks_budgeted(
                    &warning_blocks,
                    &lines,
                    line_offset,
                    warn_rem,
                    "warning",
                );
                out.push_str(&warn_str);
            } else {
                warnings_folded = true;
            }
        } else {
            warnings_folded = true;
        }
    }

    if warnings_folded && !warning_blocks.is_empty() {
        let note = if !folded_warn_note.is_empty() {
            folded_warn_note
        } else {
            format!(
                "[{} warning(s) folded — re-run with clippy/--warnings or inspect spill file]\n",
                warning_blocks.len()
            )
        };
        if out.len() + note.len() + jump.len() + 2 <= budget_bytes {
            out.push_str(&note);
        }
    }

    let tail_start = if !error_blocks.is_empty() {
        lines.len().saturating_sub(12).max(max_emitted_err_end_idx + 1)
    } else {
        lines.len().saturating_sub(16)
    };
    let mut tail_str = String::new();
    for (idx, l) in lines.iter().enumerate().skip(tail_start.min(lines.len())) {
        if warnings_folded && is_in_blocks(idx, &warning_blocks) {
            continue;
        }
        tail_str.push_str(l);
        tail_str.push('\n');
    }
    let rem = budget_bytes.saturating_sub(out.len() + jump.len() + 8);
    if !tail_str.trim().is_empty() && rem > 32 {
        out.push_str("--- tail ---\n");
        out.push_str(&truncate_utf8_fence_safe(&tail_str, rem.saturating_sub(14)));
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    if !jump.is_empty() {
        out.push_str(&jump);
    }
    truncate_utf8_fence_safe(&out, budget_bytes)
}

pub(crate) fn digest_build_log_strict(
    text: &str,
    budget_bytes: usize,
    line_offset: usize,
    jump_hint: &JumpHint,
    policy: BuildLogPolicy,
) -> String {
    if budget_bytes == 0 || (!policy.force_fold_warnings && text.len() <= budget_bytes) {
        return text.to_string();
    }
    let profile = DocProfile::analyze(text, Some("log"), false);
    if budget_bytes < 300 {
        return smart_digest_with_policy(text, budget_bytes, Some("log"), line_offset, jump_hint, policy);
    }
    digest_build_log_with_profile(&profile, text, budget_bytes, line_offset, jump_hint, policy)
}

fn sibling_prefix_key(heading: &str) -> Option<String> {
    let stripped = heading.trim().trim_start_matches('#').trim();
    if stripped.is_empty() {
        return None;
    }
    if let Some(first) = stripped.split_whitespace().next() {
        let low = first.to_ascii_lowercase();
        if low.starts_with("v0.")
            || low.starts_with("v1.")
            || low.starts_with("v2.")
            || low.starts_with("[0.")
            || low.starts_with("[1.")
            || low.starts_with("[2.")
            || low.starts_with("202")
        {
            return Some("__version_entry__".to_string());
        }
        return Some(low);
    }
    None
}

struct MapItem<'a> {
    start_line: usize,
    end_line: usize,
    level: u8,
    heading: &'a str,
    preview: &'a str,
    folded_boilerplate: usize,
    hidden_sub: usize,
}

fn render_map_pass(
    chunks: &[Chunk],
    start_idx: usize,
    line_offset: usize,
    max_level: u8,
    include_previews: bool,
) -> Vec<String> {
    let mut items: Vec<MapItem<'_>> = Vec::new();
    let mut i = start_idx;
    while i < chunks.len() {
        let c = &chunks[i];
        if c.level > max_level {
            if let Some(last) = items.last_mut() {
                if last.folded_boilerplate == 0 {
                    last.end_line = last.end_line.max(c.end_line);
                    last.hidden_sub += 1;
                }
            }
            i += 1;
            continue;
        }
        if c.is_boilerplate {
            let mut end_line = c.end_line;
            let mut sub_count = 0usize;
            let mut j = i + 1;
            while j < chunks.len()
                && chunks[j].is_boilerplate
                && (c.level == 0 || chunks[j].level == 0 || chunks[j].level > c.level)
            {
                end_line = chunks[j].end_line;
                sub_count += 1;
                j += 1;
            }
            items.push(MapItem {
                start_line: c.start_line,
                end_line,
                level: c.level,
                heading: &c.heading,
                preview: "",
                folded_boilerplate: sub_count.max(1),
                hidden_sub: 0,
            });
            i = j;
            continue;
        }

        let mut end_line = c.end_line;
        let mut hidden_sub = 0usize;
        let mut j = i + 1;
        while j < chunks.len() && chunks[j].level > max_level {
            end_line = chunks[j].end_line;
            hidden_sub += 1;
            j += 1;
        }
        items.push(MapItem {
            start_line: c.start_line,
            end_line,
            level: c.level,
            heading: &c.heading,
            preview: &c.preview,
            folded_boilerplate: 0,
            hidden_sub,
        });
        i = j;
    }

    let format_item = |item: &MapItem<'_>| -> String {
        let s = item.start_line + line_offset;
        let e = item.end_line + line_offset;
        if item.folded_boilerplate > 0 {
            return format!(
                "L{s}-{e} {} [{} subheadings folded]",
                item.heading, item.folded_boilerplate
            );
        }
        let mut line = format!("L{s}-{e} {}", item.heading);
        if item.hidden_sub > 0 {
            line.push_str(&format!(" [+{} subsections]", item.hidden_sub));
        }
        if include_previews
            && !item.preview.is_empty()
            && !item.preview.eq_ignore_ascii_case(item.heading)
        {
            line.push_str(&format!(" — {}", item.preview));
        }
        line
    };

    let mut lines: Vec<String> = Vec::with_capacity(items.len());
    let mut k = 0usize;
    while k < items.len() {
        let it = &items[k];
        if it.folded_boilerplate > 0 {
            lines.push(format_item(it));
            k += 1;
            continue;
        }
        if let Some(ref key) = sibling_prefix_key(it.heading) {
            let mut end_run = k + 1;
            while end_run < items.len()
                && items[end_run].level == it.level
                && items[end_run].folded_boilerplate == 0
                && sibling_prefix_key(items[end_run].heading).as_deref() == Some(key.as_str())
            {
                end_run += 1;
            }
            let run_len = end_run - k;
            if run_len >= 5 {
                let keep_head = if key == "__version_entry__" { 2 } else { 3 };
                for sub in &items[k..k + keep_head] {
                    lines.push(format_item(sub));
                }
                let mid_s = items[k + keep_head].start_line + line_offset;
                let mid_e = items[end_run - 2].end_line + line_offset;
                let folded_cnt = run_len - keep_head - 1;
                lines.push(format!(
                    "  [+{folded_cnt} more '{}' sibling sections, L{mid_s}-{mid_e}]",
                    if key == "__version_entry__" { "version" } else { key.as_str() }
                ));
                let last = &items[end_run - 1];
                lines.push(format_item(last));
                k = end_run;
                continue;
            }
        }
        lines.push(format_item(it));
        k += 1;
    }
    lines
}

fn format_gist_map(
    chunks: &[Chunk],
    start_idx: usize,
    kind: DocKind,
    line_offset: usize,
    map_budget: usize,
) -> (String, Option<u8>) {
    if chunks.len() <= start_idx || map_budget < 40 {
        return (String::new(), None);
    }

    let passes: &[(u8, bool)] = match kind {
        DocKind::Code => &[(6, true), (2, true), (1, true), (1, false)],
        _ => &[(6, true), (4, true), (3, true), (2, true), (2, false)],
    };

    let mut fallback_lines = Vec::new();
    let mut fallback_level: Option<u8> = None;

    for &(max_lvl, inc_prev) in passes {
        let lines = render_map_pass(chunks, start_idx, line_offset, max_lvl, inc_prev);
        let total_len: usize = lines.iter().map(|l| l.len()).sum::<usize>()
            + lines.len().saturating_sub(1);
        let lvl_tag = if max_lvl < 6 { Some(max_lvl) } else { None };
        if total_len <= map_budget {
            return (lines.join("\n"), lvl_tag);
        }
        fallback_lines = lines;
        fallback_level = lvl_tag;
    }

    let mut out = String::new();
    for (shown, l) in fallback_lines.iter().enumerate() {
        let need = l.len() + usize::from(!out.is_empty());
        if out.len() + need > map_budget.saturating_sub(28) {
            let remaining = fallback_lines.len() - shown;
            if remaining > 0 {
                let note = format!("\n... (+{remaining} more sections)");
                if out.len() + note.len() <= map_budget {
                    out.push_str(&note);
                }
            }
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(l);
    }
    (out, fallback_level)
}

fn digest_flat_thread_with_profile(
    profile: &DocProfile<'_>,
    text: &str,
    budget_bytes: usize,
    line_offset: usize,
    jump_hint: &JumpHint,
) -> String {
    let chunks = &profile.chunks;
    let total_lines = profile.total_lines.max(1);
    let est_lead_cap = (budget_bytes * 36) / 100;
    let est_lead = truncate_utf8_fence_safe(text.trim_start(), est_lead_cap);
    let est_lead_end = est_lead.lines().count().max(1);
    let js = (est_lead_end + 1).min(total_lines);
    let je = (est_lead_end + 60).min(total_lines);
    let jump = format_jump_line(
        jump_hint,
        budget_bytes,
        Some((js + line_offset, je + line_offset)),
        None,
        false,
    );
    let all_lines = profile.trimmed_lines();
    let error_blocks = if !matches!(jump_hint, JumpHint::Web { .. }) {
        extract_diagnostic_blocks_with_signals(&all_lines, Some(&profile.line_signals)).0
    } else {
        Vec::new()
    };
    let avail = budget_bytes.saturating_sub(jump.len() + 48);
    let (lead_budget, tail_budget) = if !error_blocks.is_empty() {
        // Start and end share what the error lines do not need, at least 24 % each.
        let need: usize = error_blocks
            .iter()
            .flat_map(|b| &all_lines[b.start_idx..=b.end_idx.min(all_lines.len() - 1)])
            .map(|l| l.len().min(400) + 8)
            .sum::<usize>()
            + 160;
        let ends = avail.saturating_sub(need).max(avail * 48 / 100);
        (ends / 2, ends / 2)
    } else {
        ((avail * 36) / 100, (avail * 32) / 100)
    };
    let mid_budget = avail.saturating_sub(lead_budget + tail_budget);

    let lead = truncate_utf8_fence_safe(text.trim_start(), lead_budget);

    // Pick closing/latest block ending cleanly at EOF
    let tail_raw_start = text.len().saturating_sub(tail_budget);
    let mut tail_start = output::ceil_char_boundary(text, tail_raw_start);
    if let Some(nl) = text[tail_start..].find('\n') {
        if tail_start + nl + 1 < text.len() {
            tail_start += nl + 1;
        }
    }
    while tail_start < text.len() && text.as_bytes()[tail_start].is_ascii_whitespace() {
        if text.as_bytes()[tail_start] == b'\n' {
            tail_start += 1;
        } else {
            let line_end = text[tail_start..]
                .find('\n')
                .map(|n| tail_start + n)
                .unwrap_or(text.len());
            if text[tail_start..line_end].trim().is_empty() {
                tail_start = (line_end + 1).min(text.len());
            } else {
                break;
            }
        }
    }
    let tail_slice = text[tail_start..].trim_end();
    let tail_start_line = text[..tail_start]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1
        + line_offset;
    let tail_end_line = total_lines + line_offset;

    // Pick up to 4 high-signal middle anchors (or middle error blocks for local logs) between lead and tail
    let lead_end_line = lead.lines().count().max(1);
    let tail_rel_start_line = tail_start_line.saturating_sub(line_offset);
    let mid_errors: Vec<DiagBlock> = error_blocks
        .iter()
        .copied()
        .filter(|b| b.end_idx + 1 > lead_end_line && b.start_idx + 1 < tail_rel_start_line)
        .collect();

    let mut anchors = String::new();
    let mut mid_diag_header: Option<usize> = None;
    if !mid_errors.is_empty() && mid_budget >= 80 {
        let (rendered, _, _) = format_diagnostic_blocks_budgeted(
            &mid_errors,
            &all_lines,
            line_offset,
            mid_budget.saturating_sub(48),
            "error",
        );
        if !rendered.is_empty() {
            mid_diag_header = Some(mid_errors.len());
            anchors = format!("\n{rendered}");
        }
    }

    let mid_candidates: Vec<&Chunk> = chunks
        .iter()
        .filter(|c| c.start_line > lead_end_line + 1 && c.end_line < tail_rel_start_line)
        .collect();

    if anchors.is_empty() && !mid_candidates.is_empty() && mid_budget >= 120 {
        let max_anchors = if mid_budget < 520 { 2 } else { 4 };
        let mut chosen: Vec<&Chunk> = Vec::new();
        // Priority pass 1: blocks with code fences or explicit fix:/solution:
        for c in &mid_candidates {
            let raw_low = text[c.byte_start..c.byte_end].to_ascii_lowercase();
            if (c.has_code || raw_low.contains("fix:") || raw_low.contains("solution:"))
                && chosen.len() < max_anchors
            {
                chosen.push(*c);
            }
        }
        // Priority pass 2: remaining named chapter/comment markers if slots left
        if chosen.is_empty() {
            for c in &mid_candidates {
                let p_low = c.preview.to_ascii_lowercase();
                if (p_low.starts_with("chapter ") || p_low.starts_with("comment "))
                    && chosen.len() < max_anchors
                {
                    chosen.push(*c);
                }
            }
        }
        if chosen.is_empty() {
            let step = (mid_candidates.len() / 3).max(1);
            for c in mid_candidates.iter().step_by(step).take(max_anchors.min(3)) {
                chosen.push(*c);
            }
        }
        chosen.sort_by_key(|c| c.start_line);
        let per_anchor = (mid_budget / chosen.len().max(1)).saturating_sub(24);
        for c in chosen {
            if anchors.len() + 32 >= mid_budget {
                break;
            }
            let max_snip = per_anchor.min(mid_budget - anchors.len() - 24);
            let raw_full = text[c.byte_start..c.byte_end].trim();
            let mut slice_start = 0usize;
            if raw_full.len() > max_snip {
                if let Some(hit_off) = raw_full
                    .find("```")
                    .or_else(|| raw_full.to_ascii_lowercase().find("fix:"))
                    .or_else(|| raw_full.to_ascii_lowercase().find("solution:"))
                {
                    // Walk back to start of the paragraph/line just before the signal
                    let line_start = raw_full[..hit_off].rfind('\n').map(|p| p + 1).unwrap_or(0);
                    let prev_para = raw_full[..line_start.saturating_sub(1)]
                        .rfind('\n')
                        .map(|p| p + 1)
                        .unwrap_or(line_start);
                    slice_start = prev_para;
                }
            }
            let skipped_lines = raw_full[..slice_start].bytes().filter(|&b| b == b'\n').count();
            let snip = truncate_utf8_fence_safe(&raw_full[slice_start..], max_snip);
            if !snip.is_empty() {
                anchors.push_str(&format!(
                    "\n[L{}-{}]\n{}\n",
                    c.start_line + line_offset + skipped_lines,
                    c.end_line + line_offset,
                    snip
                ));
            }
        }
    }

    let mut out = String::new();
    out.push_str(&lead);
    if let Some(err_blocks_cnt) = mid_diag_header {
        out.push_str(&format!("\n\n--- middle diagnostics ({err_blocks_cnt} error block(s)) ---"));
        out.push_str(&anchors);
    } else if !anchors.is_empty() {
        out.push_str("\n\n--- middle anchors ---");
        out.push_str(&anchors);
    } else {
        let omit_start = lead_end_line + line_offset + 1;
        let omit_end = tail_start_line.saturating_sub(1).max(omit_start);
        out.push_str(&format!("\n\n... [middle omitted; lines L{omit_start}-L{omit_end}] ...\n"));
    }
    if !tail_slice.is_empty() && tail_start > lead.len() {
        out.push_str(&format!("\n--- closing (L{tail_start_line}-L{tail_end_line}) ---\n"));
        let tail_with_fence = if text.contains("```") || text.contains("~~~") {
            let mut ft = FenceTracker::default();
            for line in text[..tail_start].lines() {
                ft.feed_line(line);
            }
            if let Some(reopen) = ft.closing_fence() {
                format!("{reopen}\n{tail_slice}")
            } else {
                tail_slice.to_string()
            }
        } else {
            tail_slice.to_string()
        };
        out.push_str(&truncate_utf8_fence_safe(
            &tail_with_fence,
            budget_bytes.saturating_sub(out.len() + jump.len() + 4),
        ));
    }
    if !jump.is_empty() && out.len() + jump.len() + 2 <= budget_bytes {
        out.push('\n');
        out.push_str(&jump);
    }
    truncate_utf8_fence_safe(&out, budget_bytes)
}

fn compact_landmarks(chunks: &[Chunk], kind: DocKind, line_offset: usize, max_bytes: usize) -> String {
    if chunks.is_empty() || max_bytes < 20 {
        return String::new();
    }
    let label = match kind {
        DocKind::Code => "Symbols: ",
        DocKind::Diff => "Files: ",
        _ => "Sections: ",
    };
    let mut parts = Vec::new();
    let mut used = label.len();
    for c in chunks {
        if c.heading.is_empty() || c.is_boilerplate {
            continue;
        }
        let clean_hd = c.heading.trim_start_matches('#').trim();
        let entry = format!("{clean_hd}(L{})", c.start_line + line_offset);
        let sep = if parts.is_empty() { 0 } else { 2 };
        if used + sep + entry.len() > max_bytes {
            break;
        }
        used += sep + entry.len();
        parts.push(entry);
        if parts.len() >= 6 {
            break;
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("{label}{}", parts.join(", "))
    }
}

fn pick_jump_target(
    chunks: &[Chunk],
    start_idx: usize,
    lead_end_line: usize,
    total_lines: usize,
    line_offset: usize,
) -> (Option<(usize, usize)>, Option<&str>) {
    let search_from = if start_idx > 0 {
        start_idx
    } else if chunks.len() > 1 {
        1
    } else {
        0
    };
    let subtree_end = |idx: usize| -> usize {
        let lvl = chunks[idx].level;
        for next in &chunks[idx + 1..] {
            if next.level > 0 && next.level <= lvl {
                return next.start_line.saturating_sub(1).max(chunks[idx].end_line);
            }
        }
        chunks.last().map(|c| c.end_line).unwrap_or(chunks[idx].end_line)
    };
    let picked = chunks
        .iter()
        .enumerate()
        .skip(search_from)
        .find(|(idx, c)| {
            !c.heading.is_empty()
                && !c.is_boilerplate
                && c.level > 0
                && c.start_line > 1
                && subtree_end(*idx).saturating_sub(c.start_line) >= 3
        })
        .or_else(|| {
            chunks
                .iter()
                .enumerate()
                .skip(search_from)
                .find(|(_, c)| !c.heading.is_empty() && !c.is_boilerplate && c.level > 0 && c.start_line > 1)
        });

    if let Some((idx, c)) = picked {
        let end = subtree_end(idx).min(c.start_line + 80);
        let sec = Some(c.heading.trim_start_matches('#').trim())
            .filter(|s| !s.is_empty() && s.len() <= 40 && !s.contains('"'));
        return (
            Some((c.start_line + line_offset, end + line_offset)),
            sec,
        );
    }

    let start = (lead_end_line + 1).min(total_lines).max(1);
    let end = (start + 79).min(total_lines);
    (Some((start + line_offset, end + line_offset)), None)
}

/// Returns how far `lead` covers `text` in source bytes (stopping before any synthetic fence closer).
fn lead_covered_end(text: &str, lead: &str) -> usize {
    let start = text.len() - text.trim_start().len();
    let source = text.as_bytes().get(start..).unwrap_or(&[]);
    let lead_bytes = lead.as_bytes();
    let mut i = 0usize;
    while i < source.len() && i < lead_bytes.len() && source[i] == lead_bytes[i] {
        i += 1;
    }
    start + i
}

/// Content-aware budget-adaptive digest (Zoom 0..3) strictly bounded by `budget_bytes`.
pub fn smart_digest(
    text: &str,
    budget_bytes: usize,
    kind_hint: Option<&str>,
    line_offset: usize,
    jump_hint: &JumpHint,
) -> String {
    smart_digest_with_policy(
        text,
        budget_bytes,
        kind_hint,
        line_offset,
        jump_hint,
        BuildLogPolicy {
            exit_failed: matches!(kind_hint, Some("log" | "failed")),
            preserve_warnings: false,
            force_fold_warnings: false,
        },
    )
}

pub(crate) fn smart_digest_with_policy(
    text: &str,
    budget_bytes: usize,
    kind_hint: Option<&str>,
    line_offset: usize,
    jump_hint: &JumpHint,
    log_policy: BuildLogPolicy,
) -> String {
    smart_digest_with_policy_and_structure(
        text,
        budget_bytes,
        kind_hint,
        line_offset,
        jump_hint,
        log_policy,
        None,
    )
}

/// `smart_digest` reusing a cached Markdown structure instead of
/// re-analyzing. For `DocKind::Markdown` every zoom level reads only
/// `kind`, `chunks`, and `total_lines` from the profile (line signals and
/// JSON fields are consulted only for BuildLog/Flat/Json), so the synthetic
/// profile below is exact. Any other kind, hint, or a structure built for
/// different text falls back to the full analyze.
pub(crate) fn smart_digest_with_structure(
    text: &str,
    budget_bytes: usize,
    kind_hint: Option<&str>,
    line_offset: usize,
    jump_hint: &JumpHint,
    structure: Option<&CachedStructure>,
) -> String {
    smart_digest_with_policy_and_structure(
        text,
        budget_bytes,
        kind_hint,
        line_offset,
        jump_hint,
        BuildLogPolicy {
            exit_failed: matches!(kind_hint, Some("log" | "failed")),
            preserve_warnings: false,
            force_fold_warnings: false,
        },
        structure,
    )
}

fn smart_digest_with_policy_and_structure(
    text: &str,
    budget_bytes: usize,
    kind_hint: Option<&str>,
    line_offset: usize,
    jump_hint: &JumpHint,
    log_policy: BuildLogPolicy,
    structure: Option<&CachedStructure>,
) -> String {
    if budget_bytes == 0 || text.len() <= budget_bytes {
        return text.to_string();
    }

    let profile = match md_structure_for(structure, text, kind_hint) {
        Some(s) if s.kind == DocKind::Markdown => {
            let segments = collect_segments(text).0;
            DocProfile {
                kind: DocKind::Markdown,
                total_lines: segments.len().max(1),
                parsed_json: None,
                json_parse_attempted: false,
                line_signals: vec![SIG_UNCOMPUTED; segments.len()],
                chunks: s.chunks.clone(),
                segments,
            }
        }
        _ => DocProfile::analyze(text, kind_hint, true),
    };
    let kind = profile.kind;
    let chunks = &profile.chunks;
    let total_lines = profile.total_lines.max(1);
    let first_line = text
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| {
            let tr = l.trim();
            let bound = &tr[..output::floor_char_boundary(tr, 512)];
            strip_md_links_inline(bound, true)
        })
        .unwrap_or_else(|| "(empty)".to_string());
    let title = if first_line.is_empty() {
        "(empty)".to_string()
    } else if first_line.len() > 72 {
        format!("{}…", &first_line[..output::floor_char_boundary(&first_line, 71)])
    } else {
        first_line
    };

    let approx_lead_end = ((budget_bytes * 36 / 100) / 80).clamp(1, total_lines);
    let (sample_range, sample_sec) =
        pick_jump_target(chunks, 0, approx_lead_end, total_lines, line_offset);
    let jump = format_jump_line(
        jump_hint,
        budget_bytes,
        sample_range,
        sample_sec,
        kind == DocKind::Json,
    );

    // Zoom 3: ultra-tight micro-budget (< 300 B)
    if budget_bytes < 300 {
        if !matches!(jump_hint, JumpHint::Web { .. }) && matches!(kind, DocKind::BuildLog | DocKind::Flat) {
            let mut err_cnt = 0usize;
            let mut first_err: Option<(usize, &str)> = None;
            for (idx, seg) in profile.segments.iter().enumerate() {
                let sig = profile.line_signals.get(idx).copied().unwrap_or(SIG_UNCOMPUTED);
                let is_err = if sig == SIG_UNCOMPUTED {
                    output::is_hard_error_line(seg.trim())
                } else {
                    (sig & SIG_ERROR) != 0
                };
                if is_err {
                    err_cnt += 1;
                    if first_err.is_none() {
                        first_err = Some((idx + 1 + line_offset, seg.trim()));
                    }
                }
            }
            if let Some((err_line_no, err_tr)) = first_err {
                let prefix = format!("[{total_lines} lines · {}B · {err_cnt} err] L{err_line_no}: ", text.len());
                let avail_err = budget_bytes.saturating_sub(prefix.len() + jump.len() + 2);
                let err_snip = truncate_diag_line_utf8(err_tr, avail_err.max(16));
                let card = if jump.is_empty() {
                    format!("{prefix}{err_snip}")
                } else {
                    format!("{prefix}{err_snip}\n{jump}")
                };
                return truncate_utf8_fence_safe(&card, budget_bytes);
            }
        }
        let card = if jump.is_empty() {
            format!("[{total_lines} lines · {}B] {title}", text.len())
        } else {
            format!("[{total_lines} lines · {}B] {title}\n{jump}", text.len())
        };
        if card.len() <= budget_bytes {
            return card;
        }
        return truncate_utf8_fence_safe(&card, budget_bytes);
    }

    // Zoom 2: compact Micro-Card (300..1200 B, typical 10-17 job run_batch)
    if budget_bytes < 1_200 {
        if !matches!(jump_hint, JumpHint::Web { .. })
            && (kind == DocKind::BuildLog
                || (kind == DocKind::Flat && profile.has_any_error()))
        {
            return digest_build_log_with_profile(
                &profile,
                text,
                budget_bytes,
                line_offset,
                jump_hint,
                log_policy,
            );
        }
        let landmarks = if kind == DocKind::Json {
            digest_json(
                text,
                (budget_bytes / 2).max(160),
                &JumpHint::None,
                profile.parsed_json.as_ref(),
                profile.json_parse_attempted,
            )
        } else {
            compact_landmarks(chunks, kind, line_offset, (budget_bytes / 3).max(80))
        };
        let overhead = jump.len() + landmarks.len() + 6;
        let lead_cap = budget_bytes.saturating_sub(overhead);
        let lead = if kind == DocKind::Json || lead_cap < 40 {
            String::new()
        } else {
            truncate_utf8_fence_safe(text.trim_start(), lead_cap)
        };
        let mut out = String::new();
        if !lead.is_empty() {
            out.push_str(&lead);
            out.push('\n');
        }
        if !landmarks.is_empty() {
            out.push_str(&landmarks);
            out.push('\n');
        }
        if !jump.is_empty() {
            out.push_str(&jump);
        }
        return truncate_utf8_fence_safe(out.trim_end(), budget_bytes);
    }

    // Zoom 1 (>= 1200 B): Specialized structure-preserving digests
    let raw = match kind {
        DocKind::Json => digest_json(
            text,
            budget_bytes,
            jump_hint,
            profile.parsed_json.as_ref(),
            profile.json_parse_attempted,
        ),
        DocKind::Table => digest_table(text, budget_bytes, line_offset, jump_hint),
        DocKind::BuildLog => digest_build_log_with_profile(
            &profile,
            text,
            budget_bytes,
            line_offset,
            jump_hint,
            log_policy,
        ),
        DocKind::Markdown | DocKind::Code | DocKind::Diff => {
            // 70% of an 8,800 B budget reaches the 5,500 B ceiling from byte 0 so a short badge
            // block before the second heading cannot hide the opening code sample.
            let lead_budget = ((budget_bytes * 70) / 100).min(5_500);
            let lead = truncate_utf8_fence_safe(text.trim_start(), lead_budget);
            let lead_source_end = lead_covered_end(text, &lead);
            let mut map_start_idx = chunks
                .iter()
                .position(|c| c.byte_end > lead_source_end)
                .unwrap_or(chunks.len());
            if map_start_idx < chunks.len() && chunks[map_start_idx].is_boilerplate {
                while map_start_idx > 0 && chunks[map_start_idx - 1].is_boilerplate {
                    map_start_idx -= 1;
                }
            }
            let lead_end_line = lead.lines().count().max(1);
            let (z1_range, z1_sec) =
                pick_jump_target(chunks, map_start_idx, lead_end_line, total_lines, line_offset);
            let z1_jump = format_jump_line(jump_hint, budget_bytes, z1_range, z1_sec, false);

            let map_budget = budget_bytes.saturating_sub(lead.len() + z1_jump.len() + 48);
            let (gist_map, depth_note) =
                format_gist_map(chunks, map_start_idx, kind, line_offset, map_budget);

            let mut out = String::new();
            out.push_str(&lead);
            if !gist_map.is_empty() {
                out.push_str("\n\n--- map (");
                out.push_str(&format!("{total_lines} lines · {}B", text.len()));
                if let Some(lvl) = depth_note {
                    out.push_str(&format!(" · headings <= H{lvl}"));
                }
                out.push_str(") ---\n");
                out.push_str(&gist_map);
            }
            if !z1_jump.is_empty() {
                out.push('\n');
                out.push_str(&z1_jump);
            }
            out
        }
        DocKind::Flat => {
            digest_flat_thread_with_profile(&profile, text, budget_bytes, line_offset, jump_hint)
        }
    };

    if raw.len() > budget_bytes {
        truncate_utf8_fence_safe(&raw, budget_bytes)
    } else {
        raw
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Notes, printed source or a status page that mention an error are not a build log: a failed
    /// command that printed 23 KB of them once got 463 bytes back although 8,800 were allowed.
    #[test]
    fn text_that_mentions_an_error_is_not_cut_down_like_a_build_log() {
        let notes = |marks: &[usize]| -> String {
            (1..=300)
                .map(|i| {
                    if marks.contains(&i) {
                        format!("n{i:03} next: check worker.log for error lines and Traceback, then stop\n")
                    } else {
                        format!("n{i:03} plain words about the plan, the budget and the people who read it\n")
                    }
                })
                .collect()
        };
        for marks in [&[23usize][..], &[299], &[23, 90, 200, 280]] {
            let text = notes(marks);
            for hint in [None, Some("failed")] {
                let d = smart_digest(&text, 8_800, hint, 0, &JumpHint::None);
                assert!(!d.contains("[build/test log:"), "{marks:?} {hint:?}: {d}");
                assert!(d.len() > 6_000 && d.len() <= 8_800, "{marks:?} {hint:?}: {} bytes", d.len());
                assert!(d.contains("n001 ") && d.contains("n300 "), "{marks:?} {hint:?}: {d}");
                for m in marks {
                    assert!(d.contains(&format!("n{m:03} next")), "{marks:?} {hint:?} {m}: {d}");
                }
            }
        }
        // A real build log stays short and leads with its error, also from an unknown wrapper.
        let mut log: String = (0..300).map(|i| format!("   Compiling crate_{i} v1.0.{i}\n")).collect();
        log.push_str("error[E0308]: mismatched types\n  --> src/main.rs:4:5\n");
        log.extend((0..200).map(|i| format!("   Compiling other_{i} v1.0.{i}\n")));
        for hint in [None, Some("failed"), Some("log")] {
            let d = smart_digest(&log, 8_800, hint, 0, &JumpHint::None);
            assert!(d.contains("E0308") && d.len() < 1_500, "{hint:?}: {} {d}", d.len());
        }
    }

    #[test]
    fn cached_structure_matches_fresh_query_find_and_digest() {
        let mut doc = String::from("# Title\n\nIntro about widgets.\n\n");
        for i in 0..12 {
            doc.push_str(&format!(
                "## Section {i}\nWidgets and gizmos in part {i}, with keywordbravo{i} details and filler prose to grow the body.\n\n"
            ));
        }
        let structure = CachedStructure::build_for_cache(&doc);
        assert!(structure.applies_to(&doc));
        assert_eq!(structure.kind, DocKind::Markdown);

        let fresh = extract_query_chunks(&doc, "gizmos keywordbravo7", 1200, Some("md"), 0, &JumpHint::None);
        let cached = extract_query_chunks_with_structure(
            &doc,
            "gizmos keywordbravo7",
            1200,
            Some("md"),
            0,
            &JumpHint::None,
            Some(&structure),
        );
        assert_eq!(cached, fresh);

        let fresh_miss = extract_query_chunks(&doc, "zzznomatch", 900, Some("md"), 0, &JumpHint::None);
        let cached_miss = extract_query_chunks_with_structure(
            &doc,
            "zzznomatch",
            900,
            Some("md"),
            0,
            &JumpHint::None,
            Some(&structure),
        );
        assert_eq!(cached_miss, fresh_miss);

        let fresh_find = extract_find_with_breadcrumbs(&doc, "gizmos", 0).unwrap();
        let cached_find = extract_find_with_breadcrumbs_cached(&doc, "gizmos", 0, Some(&structure)).unwrap();
        assert_eq!(cached_find, fresh_find);

        for budget in [200usize, 700, 1500] {
            let fresh_digest = smart_digest(&doc, budget, Some("md"), 0, &JumpHint::None);
            let cached_digest =
                smart_digest_with_structure(&doc, budget, Some("md"), 0, &JumpHint::None, Some(&structure));
            assert_eq!(cached_digest, fresh_digest, "budget {budget}");
        }

        // Serde round-trip (the on-disk sidecar format) keeps it applicable.
        let json = serde_json::to_string(&structure).unwrap();
        let back: CachedStructure = serde_json::from_str(&json).unwrap();
        assert!(back.applies_to(&doc));
        assert_eq!(back.chunks.len(), structure.chunks.len());
        assert_eq!(back.sub_chunks.len(), structure.sub_chunks.len());
    }

    #[test]
    fn cached_find_uses_no_hint_classification_like_fresh_find() {
        // Fresh --find classifies with no hint (Code here), while the cached
        // md-hint analyze lands on another kind: the separate find map must
        // reproduce the fresh breadcrumbs exactly.
        let doc = "# Title\n\nIntro alpha_marker prose.\nfn alpha() {\nfn beta() {\nfn gamma() {\nMore alpha_marker prose.\n";
        let structure = CachedStructure::build_for_cache(doc);
        let fresh = extract_find_with_breadcrumbs(doc, "alpha_marker", 0).unwrap();
        let cached = extract_find_with_breadcrumbs_cached(doc, "alpha_marker", 0, Some(&structure)).unwrap();
        assert_eq!(cached, fresh);
    }

    #[test]
    fn cached_structure_rejects_other_text_versions_and_bad_ranges() {
        let doc = "# A\n\nalpha text\n\n## B\nbeta gizmo text\n\n## C\ngamma\n";
        let structure = CachedStructure::build_for_cache(doc);
        assert!(structure.applies_to(doc));

        // Different text (e.g. a --section substring): never applied.
        assert!(!structure.applies_to(&doc[..doc.len() - 3]));
        let other = doc.replace("gamma", "GAMMA!");
        assert!(!structure.applies_to(&other));

        let mut wrong_version = structure.clone();
        wrong_version.version = CACHED_STRUCTURE_VERSION + 1;
        assert!(!wrong_version.applies_to(doc));

        let mut out_of_bounds = structure.clone();
        out_of_bounds.sub_chunks.last_mut().unwrap().byte_end = doc.len() + 5;
        assert!(!out_of_bounds.applies_to(doc));
        // Consumers fall back to the fresh path instead of slicing past the end.
        let fresh = extract_query_chunks(doc, "gizmo", 600, Some("md"), 0, &JumpHint::None);
        let guarded = extract_query_chunks_with_structure(
            doc,
            "gizmo",
            600,
            Some("md"),
            0,
            &JumpHint::None,
            Some(&out_of_bounds),
        );
        assert_eq!(guarded, fresh);

        let multibyte = "# Ünïcödé\n\n## Ä\nätext\n\n## Ö\nötext\n";
        let mut split_char = CachedStructure::build_for_cache(multibyte);
        split_char.chunks[0].byte_end = 3; // inside 'Ü'
        assert!(!split_char.applies_to(multibyte));

        // Non-md hint never uses the md-hint structure.
        let plain = smart_digest(doc, 40, None, 0, &JumpHint::None);
        let with_struct = smart_digest_with_structure(doc, 40, None, 0, &JumpHint::None, Some(&structure));
        assert_eq!(with_struct, plain);
    }

    #[test]
    fn fence_tracker_ignores_hashes_inside_code_and_closes_cut_fences() {
        let md = "# Title\n\nIntro\n\n## Code\n```python\n# not a heading\nprint(1)\nprint(2)\nprint(3)\n```\n\n## Next\nDone\n";
        let kind = classify_doc(md, Some("md"));
        assert_eq!(kind, DocKind::Markdown);
        let chunks = parse_chunks(md, kind);
        let headings: Vec<&str> = chunks.iter().map(|c| c.heading.as_str()).collect();
        assert_eq!(headings, vec!["# Title", "## Code", "## Next"]);

        // Cut mid-fence must close the fence and stay <= budget
        let cut = truncate_utf8_fence_safe(md, 42);
        assert!(cut.len() <= 42, "got {} bytes: {cut}", cut.len());
        let opens = cut.matches("```").count();
        assert_eq!(opens % 2, 0, "unbalanced fence in `{cut}`");
    }

    #[test]
    fn bm25_splits_identifiers_and_unicode_tokens_in_reading_order() {
        let toks = tokenize_bm25("ReadDirectoryChangesW max_output_bytes 测试中文");
        assert!(toks.contains(&"readdirectorychangesw".to_string()));
        assert!(toks.contains(&"directory".to_string()));
        assert!(toks.contains(&"changes".to_string()));
        assert!(toks.contains(&"max_output_bytes".to_string()));
        assert!(toks.contains(&"output".to_string()));
        assert!(toks.contains(&"bytes".to_string()));
        assert!(toks.contains(&"测试中文".to_string()));

        let doc = "# Sys\n\nIntro filler.\n\n## Watcher\nCalls ReadDirectoryChangesW cleanly.\n\n## Limits\nCaps max_output_bytes at 16KB.\n\n## CJK\n支持测试中文检索。\n";
        let out = extract_query_chunks(
            doc,
            "directory changes output bytes",
            1200,
            Some("md"),
            0,
            &JumpHint::None,
        );
        assert!(out.contains("[in: # Sys > ## Watcher"));
        assert!(out.contains("[in: # Sys > ## Limits"));
        let p1 = out.find("## Watcher").unwrap();
        let p2 = out.find("## Limits").unwrap();
        assert!(p1 < p2, "chunks must be sorted in document order");

        let cjk_doc = format!(
            "# Sys\n\n{}\n\n## CJK\n支持测试中文检索。\n",
            "Filler intro paragraph for budget sizing. ".repeat(30)
        );
        let cjk_budget = cjk_doc.len() / 2;
        assert!(cjk_budget < cjk_doc.len());
        let cjk_out = extract_query_chunks(&cjk_doc, "测试中文", cjk_budget, Some("md"), 0, &JumpHint::None);
        assert!(!cjk_out.contains("no matches"), "CJK BM25 should match:\n{cjk_out}");
        assert!(cjk_out.contains("支持测试中文检索"), "missing CJK hit:\n{cjk_out}");
        assert!(cjk_out.len() <= cjk_budget, "exceeded budget: {}", cjk_out.len());

        let miss = extract_query_chunks(doc, "nonexistentterm", 800, Some("md"), 0, &JumpHint::None);
        assert!(miss.contains("no matches for query"));
    }

    #[test]
    fn json_500kb_ndjson_and_truncated_json_digest_cleanly() {
        let mut items = Vec::new();
        for i in 0..4500 {
            items.push(format!("{{\"id\":{i},\"name\":\"item_{i}\",\"payload\":\"{}\"}}", "x".repeat(80)));
        }
        let minified = format!("{{\"meta\":{{\"total\":4500}},\"items\":[{}]}}", items.join(","));
        assert!(minified.len() > 500_000);

        let d = smart_digest(&minified, 2000, Some("json"), 0, &JumpHint::Web {
            url: "https://api.test/big.json".into(),
            compact_only: false,
        });
        assert!(d.len() <= 2000, "got {}B", d.len());
        assert!(d.contains("object(2 keys)"));
        assert!(d.contains("total"));
        assert!(d.contains("4499 more items"));
        assert!(d.contains("jq"));

        let ndjson = "{\"id\":1,\"ok\":true}\n{\"id\":2,\"ok\":false}\n".repeat(100);
        let dn = smart_digest(&ndjson, 1400, Some("json"), 0, &JumpHint::None);
        assert!(dn.len() <= 1400);
        assert!(dn.contains("ndjson: 200 records"));

        let broken = format!("{{\"key\":\"val\",\"long\":\"{}\"", "a".repeat(2500));
        let db = smart_digest(&broken, 1300, Some("json"), 0, &JumpHint::None);
        assert!(db.len() <= 1300);
        assert!(db.contains("incomplete or invalid JSON"));
    }

    #[test]
    fn rust_docs_200_trait_impls_fold_with_exact_lines() {
        let mut doc = String::from("# Struct Vec\n\nA contiguous growable array.\n\n## Methods\n\n### fn push\nAppends an element.\n\n## Trait Implementations\n\n");
        for i in 0..210 {
            doc.push_str(&format!("### impl Trait{i} for Vec\n\n#### fn method_{i}\nBody {i}.\n\n"));
        }
        doc.push_str("## Blanket Implementations\n\n### impl From<T> for T\nBlanket.\n");

        let d = smart_digest(
            &doc,
            2400,
            Some("md"),
            0,
            &JumpHint::Web {
                url: "https://doc.rust-lang.org/std/vec/struct.Vec.html".into(),
                compact_only: false,
            },
        );
        assert!(d.len() <= 2400);
        assert!(d.contains("Trait Implementations [420 subheadings folded]"));
        assert!(d.contains("Blanket Implementations"));
        assert!(!d.contains("impl Trait150"));
        let doc_lines: Vec<&str> = doc.lines().collect();
        for map_line in d.lines() {
            if let Some(rest) = map_line.strip_prefix('L') {
                if let Some((range, heading)) = rest.split_once(' ') {
                    if let Some((s, _e)) = range.split_once('-') {
                        if let Ok(line_no) = s.parse::<usize>() {
                            let hd = heading.split(" — ").next().unwrap_or(heading).trim();
                            let hd_clean = hd.split(" [").next().unwrap_or(hd).trim();
                            if !hd_clean.is_empty() && hd_clean != "(intro)" {
                                assert_eq!(doc_lines[line_no - 1].trim(), hd_clean);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn arxiv_180kb_paper_folds_references_and_maps_exact_lines() {
        let mut paper = String::from("# Attention Compression Study\n\n## Abstract\n");
        for i in 0..16 {
            paper.push_str(&format!("Abstract finding {i} demonstrates bounded KV budget behavior cleanly.\n"));
        }
        paper.push('\n');
        for sec in 1..=7 {
            paper.push_str(&format!("## {sec}. Section Title {sec}\n\n"));
            for p in 0..115 {
                paper.push_str(&format!(
                    "Paragraph {sec}.{p}: Empirical scaling across hierarchical document retrieval and citation verification shows strong recall across long contexts. Extra experimental token padding number {sec}_{p}.\n\n"
                ));
            }
        }
        paper.push_str("## References\n\n");
        for r in 1..=140 {
            paper.push_str(&format!(
                "[{r}] Author et al. (2025). Long Paper Reference Entry Number {r} on Hierarchical Compression. Proceedings of Conference {r}.\n\n"
            ));
        }
        assert!(paper.len() > 170_000, "paper only {}B", paper.len());

        let d = smart_digest(
            &paper,
            8_800,
            Some("md"),
            0,
            &JumpHint::Web {
                url: "https://arxiv.org/html/2401.99999v1".into(),
                compact_only: false,
            },
        );
        assert!(d.len() <= 8_800, "got {}B", d.len());
        assert!(d.contains("References"));
        assert!(d.contains("folded"));
        assert!(!d.contains("Reference Entry Number 139"));

        let paper_lines: Vec<&str> = paper.lines().collect();
        let mut verified_headings = 0usize;
        for map_line in d.lines() {
            if let Some(rest) = map_line.strip_prefix('L') {
                if let Some((range, heading)) = rest.split_once(' ') {
                    if let Some((s, _e)) = range.split_once('-') {
                        if let Ok(line_no) = s.parse::<usize>() {
                            let hd = heading.split(" — ").next().unwrap_or(heading).trim();
                            let hd_clean = hd.split(" [").next().unwrap_or(hd).trim();
                            if hd_clean.starts_with('#') {
                                assert_eq!(
                                    paper_lines[line_no - 1].trim(),
                                    hd_clean,
                                    "heading mismatch at L{line_no}"
                                );
                                verified_headings += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(verified_headings >= 6, "expected mapped headings, got {verified_headings}:\n{d}");
    }

    #[test]
    fn utf8_all_zoom_levels_and_compact_urls() {
        let body = "# αβγ Title\n\n".to_string()
            + &"αβγδεζηθικλμνξοπρστυφχψω line\n\n## Sec A\nContent αβ.\n\n".repeat(80);
        let long_url = format!("https://example.test/{}", "very_long_segment_".repeat(8));

        for budget in [200usize, 500, 1400, 8800, 16384] {
            let out = smart_digest(
                &body,
                budget,
                Some("md"),
                0,
                &JumpHint::Web {
                    url: long_url.clone(),
                    compact_only: false,
                },
            );
            assert!(out.len() <= budget, "budget {budget} exceeded: {}", out.len());
            if budget < 1_500 {
                assert!(
                    !out.contains(&long_url),
                    "long URL repeated in <1500B card ({budget}B)"
                );
            }
        }
    }

    #[test]
    fn rustdoc_deep_headings_step_down_clean_links_previews_and_jump_target() {
        let mut doc = String::from(
            "# Struct [String](https://doc.rust-lang.org/std/string/struct.String.html) [§](#top)\n\nA UTF-8–encoded, growable string buffer.\n\n## [Implementations](#implementations) [§](#implementations)\n\n### impl [`String`](https://doc.rust-lang.org/std/string/struct.String.html)\n\nCore inherent methods.\n\n",
        );
        for i in 0..120 {
            doc.push_str(&format!(
                "#### [`fn_{i:03}_push_str`](https://doc.rust-lang.org/std/string/struct.String.html#method.push_str)(&mut self, s: [`&str`](https://doc.rust-lang.org/std/primitive.str.html)) -> [`Result`](https://doc.rust-lang.org/std/result/enum.Result.html)<[`usize`](https://doc.rust-lang.org/std/primitive.usize.html)> [§](#method.fn_{i:03})\n\nMethod {i} appends a string slice onto this buffer.\n\n##### Examples [§](#examples.{i})\n\n[Run](https://play.rust-lang.org/?version=stable&mode=debug&edition=2021&code=%5D%0Afn+main%28%29+%7B+let+s+%3D+String%3A%3Anew%28%29%3B+%7D)\n\nReal usage guidance for method {i} starts right here.\n\n```rust\nlet mut s = String::new();\n```\n\n##### Panics [§](#panics.{i})\n\nPanics if capacity exceeds isize::MAX on method_{i:03}.\n\n##### Safety [§](#safety.{i})\n\nCaller preserves UTF-8 invariants.\n\n"
            ));
        }
        doc.push_str("## [Trait Implementations](#trait-implementations) [§](#trait-implementations)\n\n");
        for t in 0..80 {
            doc.push_str(&format!(
                "### impl Trait{t:02} for [`String`](https://doc.rust-lang.org/std/string/struct.String.html)\n\nTrait body {t}.\n\n"
            ));
        }
        doc.push_str("## [Blanket Implementations](#blanket-implementations) [§](#blanket-implementations)\n\n");
        for b in 0..10 {
            doc.push_str(&format!(
                "### impl Blanket{b:02}<T> for [`String`](https://doc.rust-lang.org/std/string/struct.String.html)\n\nBlanket body {b}.\n\n"
            ));
        }

        let target_url = "https://doc.rust-lang.org/std/string/struct.String.html";
        let out = smart_digest(
            &doc,
            8_800,
            Some("md"),
            0,
            &JumpHint::Web {
                url: target_url.into(),
                compact_only: false,
            },
        );
        assert!(out.len() <= 8_800, "exceeded 8800B: {}", out.len());
        assert!(out.contains("Trait Implementations"), "missing Trait Implementations:\n{out}");
        assert!(out.contains("Blanket Implementations"), "missing Blanket Implementations:\n{out}");
        assert!(!out.contains("more sections)"), "map cut off early instead of stepping depth:\n{out}");
        assert!(out.contains("headings <= H"), "expected depth step-down header:\n{out}");

        // Strip trailing [jump: ...] before asserting no doc.rust-lang.org URLs or anchors in map
        let map_part = out.split("[jump:").next().unwrap_or(&out);
        let after_lead = map_part.split("--- map (").nth(1).unwrap_or(map_part);
        assert!(!after_lead.contains("https://doc.rust-lang.org/"), "URL leaked into map:\n{after_lead}");
        assert!(!after_lead.contains('§'), "anchor glyph leaked into map:\n{after_lead}");
        assert!(!after_lead.contains("%5D%0A") && !after_lead.contains("fn+main"), "playground fragment leaked into previews:\n{after_lead}");

        let jump_part = out.split("[jump:").nth(1).expect("expected [jump: line");
        assert!(!jump_part.contains("--lines 1-"), "jump should not target L1 title: {jump_part}");
        assert!(!jump_part.contains("--section \"Struct String\""), "jump should not target top title: {jump_part}");
        assert!(
            jump_part.contains("--section \"Examples\"")
                || jump_part.contains("--section \"Implementations\""),
            "expected a body section after the lead: {jump_part}"
        );

        // Check BM25 breadcrumbs on deep headings with links
        let q = extract_query_chunks(&doc, "panics method_050", 2_000, Some("md"), 0, &JumpHint::None);
        assert!(q.contains("[in: "));
        for line in q.lines().filter(|l| l.starts_with("[in: ")) {
            assert!(!line.contains("https://doc.rust-lang.org/"), "URL leaked into breadcrumb: {line}");
            assert!(!line.contains('§'), "anchor glyph leaked into breadcrumb: {line}");
            assert!(line.len() < 180, "breadcrumb too long ({}B): {line}", line.len());
        }
    }

    #[test]
    fn zero_budget_truncate_returns_empty_and_tight_json_never_overflows() {
        assert_eq!(truncate_utf8_fence_safe("hello world", 0), "");

        let json_doc = r#"{"alpha": "very long payload string", "beta": [1, 2, 3, 4, 5]}"#;
        let d = smart_digest(json_doc, 24, Some("json"), 0, &JumpHint::None);
        assert!(d.len() <= 24, "tiny json digest exceeded 24B: {} ({d:?})", d.len());
    }

    #[test]
    fn warnings_never_starve_rust_error_block_across_zoom_levels() {
        let mut log = String::new();
        log.push_str("   Compiling thiserror v2.0.0\n");
        for i in 0..19 {
            log.push_str(&format!("   Compiling dep_{i:02} v0.1.0\n"));
        }
        log.push_str("warning: unused variable: error_count\n");
        for i in 0..39 {
            log.push_str(&format!(
                "warning: unused variable `var_{i:02}` in src/mod_{i:02}.rs:{i}:5\n"
            ));
        }
        log.push_str(
            "error[E0308]: mismatched types\n \
             --> src/foo.rs:42:9\n  \
              |\n\
             42 |     let x: u32 = \"hello\";\n  \
              |            ---   ^^^^^^^ expected `u32`, found `&str`\n",
        );

        for budget in [1400usize, 650, 220] {
            let d = smart_digest(&log, budget, None, 0, &JumpHint::None);
            assert!(d.len() <= budget, "budget {budget} exceeded: {}B\n{d}", d.len());
            assert!(
                d.contains("error[E0308]"),
                "budget {budget} dropped error[E0308]:\n{d}"
            );
            if budget >= 650 {
                assert!(
                    d.contains("--> src/foo.rs:42:9"),
                    "budget {budget} dropped location line:\n{d}"
                );
            }
        }
    }

    #[test]
    fn flat_runtime_log_preserves_mid_python_traceback_and_cjk_errors() {
        let mut py_lines = Vec::new();
        for i in 0..198 {
            py_lines.push(format!("[2026-01-01T00:00:{:02}] INFO worker tick {i}", i % 60));
        }
        py_lines.push("Traceback (most recent call last):".to_string());
        py_lines.push("  File \"app.py\", line 88, in handle_request".to_string());
        py_lines.push("    conn.query(sql)".to_string());
        py_lines.push("RuntimeException: db timeout".to_string());
        for i in 202..400 {
            py_lines.push(format!("[2026-01-01T00:01:{:02}] INFO cleanup step {i}", i % 60));
        }
        let py_log = py_lines.join("\n");
        let py_out = smart_digest(&py_log, 1800, None, 0, &JumpHint::None);
        assert!(py_out.len() <= 1800, "py_out exceeded 1800B: {}", py_out.len());
        assert!(py_out.contains("Traceback"), "{py_out}");
        assert!(py_out.contains("app.py"), "{py_out}");
        assert!(py_out.contains("RuntimeException: db timeout"), "{py_out}");

        let mut zh_lines = Vec::new();
        for i in 0..148 {
            zh_lines.push(format!("[INFO] 处理请求阶段进度第 {i} 步完成"));
        }
        zh_lines.push("发生致命错误: 数据库连接失败".to_string());
        zh_lines.push("  原因: ECONNREFUSED".to_string());
        for i in 150..300 {
            zh_lines.push(format!("[INFO] 后台巡检常规心跳日志第 {i} 条"));
        }
        let zh_log = zh_lines.join("\n");
        for budget in [1600usize, 600] {
            let zh_out = smart_digest(&zh_log, budget, None, 0, &JumpHint::None);
            assert!(
                zh_out.len() <= budget,
                "zh_out exceeded {budget}B: {}B\n{zh_out}",
                zh_out.len()
            );
            assert!(zh_out.contains("发生致命错误"), "missing error at {budget}B:\n{zh_out}");
            assert!(zh_out.contains("原因: ECONNREFUSED"), "missing cause at {budget}B:\n{zh_out}");
        }
    }

    #[test]
    fn many_errors_keep_first_and_last_error_blocks() {
        let mut lines = Vec::new();
        for i in 1..=35 {
            lines.push(format!(
                "error[E{i:04}]: synthetic failure detail number {i} with extra padding text for budget pressure"
            ));
        }
        let log = lines.join("\n");
        let d = smart_digest(&log, 1500, Some("log"), 0, &JumpHint::None);
        assert!(d.len() <= 1500, "exceeded 1500B: {}B", d.len());
        assert!(d.contains("error[E0001]"), "first error missing:\n{d}");
        assert!(d.contains("error[E0035]"), "last error missing:\n{d}");
        assert!(d.contains("omitted"), "omission marker missing:\n{d}");
    }

    #[test]
    fn classify_doc_handles_comments_code_and_diffs_cleanly() {
        let py_src = "# Initialize worker pool\n# Configure timeout bounds\ndef start_pool():\n    pass\n\ndef stop_pool():\n    pass\n\nclass Worker:\n    pass\n";
        assert_eq!(classify_doc(py_src, None), DocKind::Code);

        let sh_src = "#!/usr/bin/env bash\n# Step 1: setup\n# Step 2: run\nset -euo pipefail\nexport APP_MODE=prod\necho ok\n";
        assert_ne!(classify_doc(sh_src, None), DocKind::Markdown);

        let yml_src = "# Server config\n# Database settings\nserver:\n  host: 127.0.0.1\n  port: 8080\ndb:\n  pool: 16\n";
        assert_ne!(classify_doc(yml_src, None), DocKind::Markdown);

        let rs_src = "// handle error when socket disconnects\n// log error if retry limit exceeded\npub fn connect() -> Result<(), ()> { Ok(()) }\npub fn disconnect() {}\npub fn retry() {}\n";
        assert_eq!(classify_doc(rs_src, None), DocKind::Code);

        let ts_src = "// report error when token expires\n// surface error on invalid signature\nexport function verify() {}\nexport function sign() {}\nexport interface Claims { sub: string }\n";
        assert_eq!(classify_doc(ts_src, None), DocKind::Code);

        let go_src = "// return error on invalid header\n// wrap error with context\nfunc Parse() error { return nil }\nfunc Validate() error { return nil }\ntype Config struct { Port int }\n";
        assert_eq!(classify_doc(go_src, None), DocKind::Code);

        let diff_with_log_lines = "diff --git a/build.log b/build.log\n--- a/build.log\n+++ b/build.log\n@@ -1,3 +1,8 @@\n+   Compiling alpha v0.1.0\n+   Compiling beta v0.1.0\n+   Compiling gamma v0.1.0\n+   Compiling delta v0.1.0\n+   Compiling eps v0.1.0\n+error: old error line\n";
        assert_eq!(classify_doc(diff_with_log_lines, None), DocKind::Diff);
    }

    #[test]
    fn traceback_past_eight_frames_preserves_closing_exception_and_go_jest() {
        let mut lines = Vec::new();
        for i in 0..80 {
            lines.push(format!("INFO request tick {i}"));
        }
        lines.push("Traceback (most recent call last):".to_string());
        for f in 0..12 {
            lines.push(format!("  File \"pkg/mod_{f}.py\", line {}, in call_{f}", f + 10));
            lines.push(format!("    step_{f}()"));
        }
        lines.push("ValueError: deep failure past 8 frames".to_string());
        for i in 80..160 {
            lines.push(format!("INFO cleanup tick {i}"));
        }
        let py_log = lines.join("\n");
        let py_digest = smart_digest(&py_log, 2200, None, 0, &JumpHint::None);
        assert!(py_digest.len() <= 2200, "exceeded 2200B: {}", py_digest.len());
        assert!(py_digest.contains("Traceback (most recent call last):"), "{py_digest}");
        assert!(
            py_digest.contains("ValueError: deep failure past 8 frames"),
            "closing exception past 8 frames was lost:\n{py_digest}"
        );

        let mut go_lines = vec!["=== RUN   TestRouter".to_string()];
        for i in 0..40 {
            go_lines.push(format!("--- PASS: TestOk_{i:02} (0.00s)"));
        }
        go_lines.push("--- FAIL: TestAuthMiddleware (0.02s)".to_string());
        go_lines.push("    auth_test.go:44: expected 401, got 200".to_string());
        go_lines.push("FAIL\texample.com/router\t0.045s".to_string());
        let go_log = go_lines.join("\n");
        let go_digest = smart_digest(&go_log, 700, Some("log"), 0, &JumpHint::None);
        assert!(go_digest.contains("--- FAIL: TestAuthMiddleware"), "{go_digest}");
        assert!(go_digest.contains("auth_test.go:44"), "{go_digest}");
        assert!(go_digest.contains("FAIL\texample.com/router"), "{go_digest}");
    }

    #[test]
    fn linear_md_link_scanner_and_bounded_first_line_title() {
        let start = std::time::Instant::now();
        let unclosed_brackets = format!("{}[ok](https://example.test)", "[".repeat(80_000));
        let out1 = strip_md_links_inline(&unclosed_brackets, true);
        assert!(out1.ends_with("ok"));

        let unclosed_parens = format!("{}[ok](https://example.test)", "[a](".repeat(40_000));
        let out2 = strip_md_links_inline(&unclosed_parens, true);
        assert!(out2.ends_with("ok"));

        let deeply_nested = format!(
            "{}inner{}",
            "[".repeat(1_000),
            "](https://x.test)".repeat(1_000)
        );
        let out3 = strip_md_links_inline(&deeply_nested, true);
        assert!(out3.contains("inner"));

        let huge_first_line = format!(
            "# {}[Title](https://example.test)\n\n## Body\nNormal text.\n",
            "[".repeat(300_000)
        );
        let d = smart_digest(&huge_first_line, 240, Some("md"), 0, &JumpHint::None);
        assert!(d.len() <= 240);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "quadratic link scanner regression: took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn doc_profile_single_pass_and_diag_line_bounds() {
        let json_src = r#"{"items": [1, 2, 3], "ok": true}"#;
        let jp = DocProfile::analyze(json_src, None, true);
        assert_eq!(jp.kind, DocKind::Json);
        assert!(jp.json_parse_attempted);
        assert!(jp.parsed_json.is_some());

        let ndjson_src = "{\"id\":1}\n{\"id\":2}\n";
        let np = DocProfile::analyze(ndjson_src, None, false);
        assert_eq!(np.kind, DocKind::Json);
        assert!(np.json_parse_attempted);
        assert!(np.parsed_json.is_none());

        let log_src = "   Compiling a v0.1.0\n   Compiling b v0.1.0\n   Compiling c v0.1.0\n   Compiling d v0.1.0\n   Compiling e v0.1.0\nwarning: unused `x`\nerror[E0308]: mismatched types\n";
        let lp = DocProfile::analyze(log_src, None, true);
        assert_eq!(lp.kind, DocKind::BuildLog);
        assert!(lp.has_any_error());
        assert_eq!(lp.total_lines, 7);

        let md_src = "# Title\n\nIntro\n\n## Section 1\nBody\n";
        let mp = DocProfile::analyze(md_src, None, true);
        assert_eq!(mp.kind, DocKind::Markdown);
        assert_eq!(mp.chunks.len(), 2);

        // truncate_diag_line_utf8 never exceeds max_bytes even on tiny budgets and multi-byte chars
        let diag = "error: invalid token αβγδεζηθικ";
        for cap in [0usize, 1, 2, 3, 4, 15, 22] {
            let t = truncate_diag_line_utf8(diag, cap);
            assert!(t.len() <= cap, "diag line exceeded {cap}B: {} ({t:?})", t.len());
        }
    }

    #[test]
    fn sparse_bm25_handles_large_queries_and_ranks_exact_hit_first() {
        let mut doc = String::new();
        for i in 0..80 {
            doc.push_str(&format!(
                "## Section {i}\nOrdinary paragraph text for chapter {i} with unrelated words.\n\n"
            ));
        }
        doc.push_str("## Target Section\nThe needle_alpha_token and needle_beta_token live here.\n\n");
        let wide_query = format!(
            "needle_alpha_token needle_beta_token {}",
            (0..200).map(|i| format!("fillerterm{i}")).collect::<Vec<_>>().join(" ")
        );
        let out = extract_query_chunks(&doc, &wide_query, 1_500, Some("md"), 0, &JumpHint::None);
        assert!(
            out.contains("Target Section") && out.contains("needle_alpha_token"),
            "sparse BM25 missed target chunk: {out}"
        );
    }

    #[test]
    fn digest_lead_includes_code_past_the_second_heading() {
        let mut doc = String::from(
            "# Title\n\nbadge badges badges\n\n## Overview\n\nShort overview before the sample.\n\n",
        );
        while doc.len() < 3_800 {
            doc.push_str("padding keeps the sample past the old 36 percent lead.\n");
        }
        doc.push_str("```rust\nfn echo() { TcpListener::bind(\"127.0.0.1:8080\"); }\n```\n\n");
        while doc.len() < 9_200 {
            doc.push_str(
                "## Later section\n\nThis section is only a map entry after the lead.\n\n",
            );
        }
        let out = smart_digest(&doc, 8_800, Some("md"), 0, &JumpHint::None);
        let sample = out
            .find("TcpListener::bind")
            .unwrap_or_else(|| panic!("missing opening sample:\n{out}"));
        let map_at = out.find("--- map").unwrap_or(out.len());
        assert!(
            sample < map_at,
            "sample landed in the map instead of the lead:\n{out}"
        );
        assert!(out.contains("Later section"), "{out}");
    }

    #[test]
    fn centered_snippet_and_query_chunks_never_cut_inside_open_fences() {
        let mut raw =
            String::from("intro paragraph without the keyword.\n\n```rust\nfn main() {\n");
        raw.push_str("    let listener = TcpListener::bind(\"127.0.0.1:8080\");\n");
        for i in 0..24 {
            raw.push_str(&format!("    let step_{i} = {i};\n"));
        }
        raw.push_str("    socket.write_all(&buf);\n}\n```\n");
        let terms = vec!["tcplistener".to_string()];
        let out = centered_snippet(&raw, &terms, "tcplistener", 180, 1_500);
        assert!(fence_is_closed(&out), "{out}");
        assert!(out.contains("```rust"), "lost fence opener:\n{out}");
        assert!(
            out.contains("write_all"),
            "fence should extend through the closer:\n{out}"
        );

        let mut huge =
            String::from("intro paragraph with tcplistener mention.\n\n```rust\nfn main() {\n");
        huge.push_str("    let listener = TcpListener::bind(\"127.0.0.1:8080\");\n");
        for i in 0..200 {
            huge.push_str(&format!("    let padding_{i} = {i};\n"));
        }
        huge.push_str("    socket.write_all(&buf);\n}\n```\n");
        let dropped = centered_snippet(&huge, &terms, "tcplistener", 180, 600);
        assert!(fence_is_closed(&dropped), "{dropped}");
        assert!(
            !dropped.contains("fn main()"),
            "unclosable fence should be dropped before opener rather than cut mid-block:\n{dropped}"
        );

        // End-to-end query extraction under a tight total budget must never cut mid-fence.
        let full_doc = format!("# Networking\n\n## Server\n{huge}\n## Notes\nPlain tcplistener note.\n");
        let q_out = extract_query_chunks(&full_doc, "tcplistener", 500, Some("md"), 0, &JumpHint::None);
        assert!(q_out.len() <= 500, "{}", q_out.len());
        assert!(fence_is_closed(&q_out), "unclosed fence in query output:\n{q_out}");
    }
}
