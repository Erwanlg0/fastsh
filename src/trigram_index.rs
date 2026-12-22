use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use parking_lot::RwLock;

use crate::atomic_fs::write_atomic_safe;
use crate::hash_ops::sha256_bytes;
use crate::workspace_cache::{
    is_binary_sample, lru_key, DirectoryId, MAX_SINGLE_CACHED_FILE_BYTES,
};

const INDEX_MAGIC: [u8; 8] = *b"FSHIDX01";
const INDEX_VERSION: u32 = 3;
pub(crate) const MAX_TRIGRAMS_PER_FILE: usize = 8_192;
pub(crate) const MAX_INDEXED_FILE_BYTES: usize = MAX_SINGLE_CACHED_FILE_BYTES;
const MAX_DISK_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_DISK_CACHE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_REGEX_DEPTH: usize = 64;

pub const FILE_FLAG_BINARY: u8 = 1 << 0;
pub const FILE_FLAG_ALWAYS_SCAN: u8 = 1 << 1;
pub const FILE_FLAG_INDEXED: u8 = 1 << 2;
pub const FILE_FLAG_LINE_COUNT_VALID: u8 = 1 << 3;
pub const FILE_FLAG_IS_FILE: u8 = 1 << 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexedFileMeta {
    pub size: u64,
    pub mtime_ns: u128,
    pub change_time: i64,
    pub file_id: u64,
    pub line_count: u32,
    pub flags: u8,
}

impl IndexedFileMeta {
    pub fn not_file() -> Self {
        Self {
            size: 0,
            mtime_ns: 0,
            change_time: 0,
            file_id: 0,
            line_count: 0,
            flags: 0,
        }
    }

    pub fn unindexed(size: u64, mtime_ns: u128, change_time: i64, file_id: u64) -> Self {
        Self {
            size,
            mtime_ns,
            change_time,
            file_id,
            line_count: 0,
            flags: FILE_FLAG_IS_FILE | FILE_FLAG_ALWAYS_SCAN,
        }
    }

    #[inline]
    pub fn is_file(self) -> bool {
        (self.flags & FILE_FLAG_IS_FILE) != 0
    }

    #[inline]
    pub fn is_always_scan(self) -> bool {
        (self.flags & FILE_FLAG_ALWAYS_SCAN) != 0
    }

    #[inline]
    pub fn has_line_count(self) -> bool {
        (self.flags & FILE_FLAG_IS_FILE) != 0 && (self.flags & FILE_FLAG_LINE_COUNT_VALID) != 0
    }
}

#[derive(Clone, Debug)]
pub struct FileExtract {
    pub meta: IndexedFileMeta,
    pub trigrams: Vec<u32>,
}

/// Reusable O(1)-reset open-addressed trigram deduplicator (zero per-file heap churn).
pub struct TrigramScratch {
    slots: Vec<u32>,
    stamps: Vec<u16>,
    gen: u16,
}

impl Default for TrigramScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl TrigramScratch {
    const CAP: usize = 16_384; // power of two; >= 2x MAX_TRIGRAMS_PER_FILE
    const MASK: usize = Self::CAP - 1;

    pub fn new() -> Self {
        Self {
            slots: vec![0; Self::CAP],
            stamps: vec![0; Self::CAP],
            gen: 1,
        }
    }

    #[inline]
    fn reset(&mut self) {
        self.gen = self.gen.wrapping_add(1);
        if self.gen == 0 {
            self.stamps.fill(0);
            self.gen = 1;
        }
    }

    /// Returns `true` if `tri` was newly inserted, `false` if already present.
    #[inline]
    fn insert(&mut self, tri: u32) -> bool {
        let mut idx = ((tri.wrapping_mul(0x9E37_79B1)) >> 18) as usize & Self::MASK;
        let g = self.gen;
        loop {
            if self.stamps[idx] != g {
                self.stamps[idx] = g;
                self.slots[idx] = tri;
                return true;
            }
            if self.slots[idx] == tri {
                return false;
            }
            idx = (idx + 1) & Self::MASK;
        }
    }
}

#[inline]
fn pack_trigram(b0: u8, b1: u8, b2: u8) -> u32 {
    ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32)
}

#[inline]
fn has_unicode_ascii_fold_trap(bytes: &[u8]) -> bool {
    // Rust regex simple Unicode case-folding maps two non-ASCII codepoints into ASCII:
    // - U+017F (LATIN SMALL LETTER LONG S, UTF-8: 0xC5 0xBF) folds with 's'/'S'
    // - U+212A (KELVIN SIGN, UTF-8: 0xE2 0x84 0xAA) folds with 'k'/'K'
    let mut i = 0;
    let n = bytes.len();
    while i < n {
        let b = bytes[i];
        if b == 0xC5 && i + 1 < n && bytes[i + 1] == 0xBF {
            return true;
        }
        if b == 0xE2 && i + 2 < n && bytes[i + 1] == 0x84 && bytes[i + 2] == 0xAA {
            return true;
        }
        i += 1;
    }
    false
}

/// Extract exact metadata (`line_count`, `is_binary`) and ASCII-lowercased trigrams from file bytes.
/// Guarantees zero false negatives: any binary, UTF-16 BOM, non-UTF-8, oversized, Unicode-fold-trap,
/// or high-cardinality (>MAX_TRIGRAMS_PER_FILE) file is flagged `FILE_FLAG_ALWAYS_SCAN` (or `BINARY`).
pub fn extract_file_index(
    bytes: &[u8],
    size: u64,
    mtime_ns: u128,
    change_time: i64,
    file_id: u64,
    scratch: &mut TrigramScratch,
) -> FileExtract {
    let line_count = memchr::memchr_iter(b'\n', bytes).count();
    let line_count_u32 = u32::try_from(line_count).ok();
    let lc_flag = if line_count_u32.is_some() {
        FILE_FLAG_LINE_COUNT_VALID
    } else {
        0
    };
    let lc_val = line_count_u32.unwrap_or(0);

    let sample = &bytes[..bytes.len().min(8192)];
    if is_binary_sample(sample) {
        return FileExtract {
            meta: IndexedFileMeta {
                size,
                mtime_ns,
                change_time,
                file_id,
                line_count: lc_val,
                flags: FILE_FLAG_IS_FILE | FILE_FLAG_BINARY | lc_flag,
            },
            trigrams: Vec::new(),
        };
    }

    // UTF-16 BOM files contain NULs between ASCII chars and are decoded by grep-searcher.
    if bytes.starts_with(b"\xFF\xFE") || bytes.starts_with(b"\xFE\xFF") {
        return FileExtract {
            meta: IndexedFileMeta {
                size,
                mtime_ns,
                change_time,
                file_id,
                line_count: lc_val,
                flags: FILE_FLAG_IS_FILE | FILE_FLAG_ALWAYS_SCAN | lc_flag,
            },
            trigrams: Vec::new(),
        };
    }

    // Only index files up to MAX_INDEXED_FILE_BYTES that are valid UTF-8 and free of U+017F/U+212A.
    if bytes.len() > MAX_INDEXED_FILE_BYTES || std::str::from_utf8(bytes).is_err() {
        return FileExtract {
            meta: IndexedFileMeta {
                size,
                mtime_ns,
                change_time,
                file_id,
                line_count: lc_val,
                flags: FILE_FLAG_IS_FILE | FILE_FLAG_ALWAYS_SCAN | lc_flag,
            },
            trigrams: Vec::new(),
        };
    }

    if !bytes.is_ascii() && has_unicode_ascii_fold_trap(bytes) {
        return FileExtract {
            meta: IndexedFileMeta {
                size,
                mtime_ns,
                change_time,
                file_id,
                line_count: lc_val,
                flags: FILE_FLAG_IS_FILE | FILE_FLAG_ALWAYS_SCAN | lc_flag,
            },
            trigrams: Vec::new(),
        };
    }

    if bytes.len() < 3 {
        return FileExtract {
            meta: IndexedFileMeta {
                size,
                mtime_ns,
                change_time,
                file_id,
                line_count: lc_val,
                flags: FILE_FLAG_IS_FILE | FILE_FLAG_INDEXED | lc_flag,
            },
            trigrams: Vec::new(),
        };
    }

    scratch.reset();
    let mut tris = Vec::with_capacity(bytes.len().min(1024));
    let mut b0 = bytes[0].to_ascii_lowercase();
    let mut b1 = bytes[1].to_ascii_lowercase();
    let mut run_len = if b1 == b'\n' || b1 == b'\r' {
        0usize
    } else if b0 == b'\n' || b0 == b'\r' {
        1usize
    } else {
        2usize
    };

    for &raw in &bytes[2..] {
        let b2 = raw.to_ascii_lowercase();
        if b2 == b'\n' || b2 == b'\r' {
            b0 = b1;
            b1 = b2;
            run_len = 0;
            continue;
        }
        run_len += 1;
        if run_len >= 3 {
            let tri = pack_trigram(b0, b1, b2);
            if scratch.insert(tri) {
                if tris.len() >= MAX_TRIGRAMS_PER_FILE {
                    return FileExtract {
                        meta: IndexedFileMeta {
                            size,
                            mtime_ns,
                            change_time,
                            file_id,
                            line_count: lc_val,
                            flags: FILE_FLAG_IS_FILE | FILE_FLAG_ALWAYS_SCAN | lc_flag,
                        },
                        trigrams: Vec::new(),
                    };
                }
                tris.push(tri);
            }
        }
        b0 = b1;
        b1 = b2;
    }

    FileExtract {
        meta: IndexedFileMeta {
            size,
            mtime_ns,
            change_time,
            file_id,
            line_count: lc_val,
            flags: FILE_FLAG_IS_FILE | FILE_FLAG_INDEXED | lc_flag,
        },
        trigrams: tris,
    }
}

// ============================================================================
// Exact Sound Required-Trigram Query Analyzer
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrigramQuery {
    /// Cannot safely prune files (fallback to full scan).
    All,
    /// Conjunction of exact required ASCII-lowercased trigrams (sorted & deduped).
    Trigrams(Vec<u32>),
    /// Logical AND of sub-queries.
    And(Vec<TrigramQuery>),
    /// Logical OR of sub-queries (e.g., regex alternation `a|b` or multiple `-e` patterns).
    Or(Vec<TrigramQuery>),
}

impl TrigramQuery {
    pub fn is_all(&self) -> bool {
        matches!(self, TrigramQuery::All)
    }

    /// Build a sound `TrigramQuery` from one or more search patterns.
    /// `case_insensitive_mode`:
    /// - `None` => smart-case (case-insensitive unless pattern contains an uppercase char; conservatively treated as ci=true for non-ASCII safety)
    /// - `Some(true)` => case-insensitive
    /// - `Some(false)` => case-sensitive
    pub fn from_patterns(
        patterns: &[String],
        fixed_strings: bool,
        case_insensitive_mode: Option<bool>,
        invert_match: bool,
        text_mode: bool,
        non_utf8_explicit: bool,
    ) -> Self {
        if invert_match || text_mode || non_utf8_explicit || patterns.is_empty() {
            return TrigramQuery::All;
        }
        let mut branches = Vec::with_capacity(patterns.len());
        for pat in patterns {
            // For `-S` (smart-case) on regexes, syntax tokens like `(?P<A>...)`, `\S`, or `(?U)`
            // contain uppercase letters that grep-regex does NOT treat as uppercase literals.
            // Because our index always ASCII-lowercases ASCII bytes, setting `ci = true` on
            // smart-case regexes preserves 100% of ASCII trigram pruning while staying sound
            // for every non-ASCII literal.
            let ci = match case_insensitive_mode {
                Some(b) => b,
                None => {
                    if fixed_strings {
                        !pat.chars().any(|c| c.is_uppercase())
                    } else {
                        true
                    }
                }
            };
            let q = if fixed_strings {
                Self::from_fixed_string(pat, ci)
            } else {
                Self::from_regex(pat, ci)
            };
            if q.is_all() {
                return TrigramQuery::All;
            }
            branches.push(q);
        }
        Self::simplify_or(branches)
    }

    pub fn from_fixed_string(pat: &str, ci: bool) -> Self {
        let mut tris = Vec::new();
        let mut run = Vec::new();
        for ch in pat.chars() {
            if ch == '\r' || ch == '\n' {
                push_run_trigrams(&run, &mut tris);
                run.clear();
                continue;
            }
            if ci && !ch.is_ascii() {
                push_run_trigrams(&run, &mut tris);
                run.clear();
                continue;
            }
            let mut buf = [0u8; 4];
            for &b in ch.encode_utf8(&mut buf).as_bytes() {
                run.push(b.to_ascii_lowercase());
            }
        }
        push_run_trigrams(&run, &mut tris);
        if tris.is_empty() {
            TrigramQuery::All
        } else {
            tris.sort_unstable();
            tris.dedup();
            TrigramQuery::Trigrams(tris)
        }
    }

    pub fn from_regex(pattern: &str, ci: bool) -> Self {
        let mut parser = RegexTrigramParser {
            chars: pattern.chars().collect(),
            pos: 0,
            depth: 0,
        };
        let Some(res) = parser.parse_alt(ci) else {
            return TrigramQuery::All;
        };
        if parser.pos != parser.chars.len() {
            return TrigramQuery::All;
        }
        res.into_query()
    }

    fn simplify_and(items: Vec<TrigramQuery>) -> TrigramQuery {
        let mut merged_tris: Vec<u32> = Vec::new();
        let mut rest: Vec<TrigramQuery> = Vec::new();
        for item in items {
            match item {
                TrigramQuery::All => {}
                TrigramQuery::Trigrams(t) => merged_tris.extend(t),
                TrigramQuery::And(sub) => {
                    for s in sub {
                        match s {
                            TrigramQuery::All => {}
                            TrigramQuery::Trigrams(t) => merged_tris.extend(t),
                            other => rest.push(other),
                        }
                    }
                }
                other => rest.push(other),
            }
        }
        if !merged_tris.is_empty() {
            merged_tris.sort_unstable();
            merged_tris.dedup();
            if rest.is_empty() {
                return TrigramQuery::Trigrams(merged_tris);
            }
            rest.insert(0, TrigramQuery::Trigrams(merged_tris));
        }
        match rest.len() {
            0 => TrigramQuery::All,
            1 => rest.pop().unwrap(),
            _ => TrigramQuery::And(rest),
        }
    }

    fn simplify_or(items: Vec<TrigramQuery>) -> TrigramQuery {
        if items.is_empty() {
            return TrigramQuery::All;
        }
        let mut flat = Vec::with_capacity(items.len());
        for item in items {
            match item {
                TrigramQuery::All => return TrigramQuery::All,
                TrigramQuery::Or(sub) => {
                    for s in sub {
                        if s.is_all() {
                            return TrigramQuery::All;
                        }
                        flat.push(s);
                    }
                }
                other => flat.push(other),
            }
        }
        match flat.len() {
            0 => TrigramQuery::All,
            1 => flat.pop().unwrap(),
            _ => TrigramQuery::Or(flat),
        }
    }
}

fn push_run_trigrams(run: &[u8], out: &mut Vec<u32>) {
    if run.len() < 3 {
        return;
    }
    for w in run.windows(3) {
        out.push(pack_trigram(w[0], w[1], w[2]));
    }
}

/// Intermediate representation of a regex sub-expression preserving exact literal adjacency.
#[derive(Debug, Clone)]
enum ExprVal {
    /// Matches an exact contiguous sequence of ASCII-lowercased bytes (never contains \r or \n).
    ExactLit(Vec<u8>),
    /// Matches with some required `TrigramQuery` (not guaranteed to be a single contiguous literal).
    Query(TrigramQuery),
    /// Matches empty / breaks literal adjacency with no trigram requirement of its own.
    Wildcard,
}

impl ExprVal {
    fn into_query(self) -> TrigramQuery {
        match self {
            ExprVal::ExactLit(bytes) => {
                let mut tris = Vec::new();
                push_run_trigrams(&bytes, &mut tris);
                if tris.is_empty() {
                    TrigramQuery::All
                } else {
                    tris.sort_unstable();
                    tris.dedup();
                    TrigramQuery::Trigrams(tris)
                }
            }
            ExprVal::Query(q) => q,
            ExprVal::Wildcard => TrigramQuery::All,
        }
    }
}

struct RegexTrigramParser {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
}

#[derive(Clone, Copy)]
enum Quantifier {
    Optional,        // ?, *, {0}, {0,n}
    ExactOne,        // {1}
    AtLeastOne(u32, Option<u32>), // +, {m,}, {m,n} where m >= 1
}

impl RegexTrigramParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn parse_alt(&mut self, mut ci: bool) -> Option<ExprVal> {
        self.depth += 1;
        if self.depth > MAX_REGEX_DEPTH {
            self.depth -= 1;
            return None;
        }
        let first = self.parse_concat(&mut ci)?;
        if self.peek() != Some('|') {
            self.depth -= 1;
            return Some(first);
        }
        let mut branches = vec![first.into_query()];
        while self.peek() == Some('|') {
            self.pos += 1;
            // Inline flags like `(?i)` persist across subsequent `|` branches in the same group.
            let next_branch = self.parse_concat(&mut ci)?;
            branches.push(next_branch.into_query());
        }
        self.depth -= 1;
        Some(ExprVal::Query(TrigramQuery::simplify_or(branches)))
    }

    fn parse_concat(&mut self, ci: &mut bool) -> Option<ExprVal> {
        let mut cur_lit: Vec<u8> = Vec::new();
        let mut parts: Vec<TrigramQuery> = Vec::new();
        let mut pure_lit = true;

        let flush_lit = |cur_lit: &mut Vec<u8>, parts: &mut Vec<TrigramQuery>| {
            if cur_lit.len() >= 3 {
                let mut tris = Vec::new();
                push_run_trigrams(cur_lit, &mut tris);
                if !tris.is_empty() {
                    tris.sort_unstable();
                    tris.dedup();
                    parts.push(TrigramQuery::Trigrams(tris));
                }
            }
            cur_lit.clear();
        };

        while let Some(c) = self.peek() {
            if c == ')' || c == '|' {
                break;
            }

            // Inline standalone flag setting like `(?i)`, `(?-i)`, `(?m)`, `(?x)`
            if c == '(' && self.chars.get(self.pos + 1) == Some(&'?') {
                if let Some(flag_res) = self.try_parse_inline_flag_stmt(ci) {
                    if !flag_res {
                        // Unknown or verbose (?x) flag: fail-open for whole expression.
                        return None;
                    }
                    // Flags do not consume bytes; keep cur_lit intact.
                    continue;
                }
            }

            let atom = self.parse_atom(*ci)?;
            let quant = self.parse_stacked_quantifiers();

            match quant {
                None | Some(Quantifier::ExactOne) => match atom {
                    ExprVal::ExactLit(bytes) => {
                        cur_lit.extend_from_slice(&bytes);
                    }
                    ExprVal::Query(q) => {
                        pure_lit = false;
                        flush_lit(&mut cur_lit, &mut parts);
                        if !q.is_all() {
                            parts.push(q);
                        }
                    }
                    ExprVal::Wildcard => {
                        pure_lit = false;
                        flush_lit(&mut cur_lit, &mut parts);
                    }
                },
                Some(Quantifier::Optional) => {
                    // Atom is optional (?, *, {0,n}): previous cur_lit stays valid,
                    // atom itself is discarded and breaks adjacency.
                    pure_lit = false;
                    flush_lit(&mut cur_lit, &mut parts);
                }
                Some(Quantifier::AtLeastOne(min_rep, max_rep)) => match atom {
                    ExprVal::ExactLit(bytes) => {
                        if max_rep == Some(min_rep)
                            && bytes.len().saturating_mul(min_rep as usize) <= 64
                        {
                            for _ in 0..min_rep {
                                cur_lit.extend_from_slice(&bytes);
                            }
                        } else {
                            // X+ or X{m,n} (m>=1): prefix+X ALWAYS occurs at start,
                            // and X+suffix ALWAYS occurs at end!
                            pure_lit = false;
                            cur_lit.extend_from_slice(&bytes);
                            flush_lit(&mut cur_lit, &mut parts);
                            if bytes.len() <= 64 {
                                cur_lit.extend_from_slice(&bytes);
                            }
                        }
                    }
                    ExprVal::Query(q) => {
                        pure_lit = false;
                        flush_lit(&mut cur_lit, &mut parts);
                        if !q.is_all() {
                            parts.push(q);
                        }
                    }
                    ExprVal::Wildcard => {
                        pure_lit = false;
                        flush_lit(&mut cur_lit, &mut parts);
                    }
                },
            }
        }

        if pure_lit {
            return Some(ExprVal::ExactLit(cur_lit));
        }
        flush_lit(&mut cur_lit, &mut parts);
        if parts.is_empty() {
            Some(ExprVal::Wildcard)
        } else {
            Some(ExprVal::Query(TrigramQuery::simplify_and(parts)))
        }
    }

    /// Attempts to parse a standalone flag statement `(?flags)` (closing with `)` rather than `:`).
    /// Returns `None` if this is a grouped expression `(?flags:...)`, `(?:...)`, `(?P<name>...)`, etc.
    /// Returns `Some(true)` if recognized and applied safely, `Some(false)` if unsupported (like `x`).
    fn try_parse_inline_flag_stmt(&mut self, ci: &mut bool) -> Option<bool> {
        let mut p = self.pos + 2; // past `(?`
        let mut neg = false;
        let mut new_ci = *ci;
        let mut saw_flag = false;
        while p < self.chars.len() {
            match self.chars[p] {
                ')' if saw_flag => {
                    self.pos = p + 1;
                    *ci = new_ci;
                    return Some(true);
                }
                ':' => return None, // scoped flag group `(?i:...)`, handled in parse_atom
                '-' if !neg => {
                    neg = true;
                }
                'i' => {
                    saw_flag = true;
                    new_ci = !neg;
                }
                'm' | 's' | 'U' | 'u' | 'R' => {
                    saw_flag = true;
                }
                'x' => {
                    if !neg {
                        return Some(false); // verbose/extended whitespace mode -> bail out safely
                    }
                    saw_flag = true;
                }
                _ => return None,
            }
            p += 1;
        }
        None
    }

    fn parse_atom(&mut self, ci: bool) -> Option<ExprVal> {
        let c = self.next()?;
        match c {
            '(' => self.parse_group(ci),
            '[' => {
                self.skip_char_class()?;
                Some(ExprVal::Wildcard)
            }
            '.' | '^' | '$' => Some(ExprVal::Wildcard),
            '\\' => self.parse_escape(ci),
            // Unexpected quantifier or unescaped brace/metachar -> fail open safely
            '*' | '+' | '?' => None,
            '{' | '}' => Some(ExprVal::Wildcard),
            '\r' | '\n' => Some(ExprVal::Wildcard),
            other => Some(self.char_to_expr(other, ci)),
        }
    }

    fn char_to_expr(&self, ch: char, ci: bool) -> ExprVal {
        if ch == '\r' || ch == '\n' {
            return ExprVal::Wildcard;
        }
        if ci && !ch.is_ascii() {
            return ExprVal::Wildcard;
        }
        let mut buf = [0u8; 4];
        let mut out = Vec::with_capacity(4);
        for &b in ch.encode_utf8(&mut buf).as_bytes() {
            out.push(b.to_ascii_lowercase());
        }
        ExprVal::ExactLit(out)
    }

    fn parse_group(&mut self, parent_ci: bool) -> Option<ExprVal> {
        let mut group_ci = parent_ci;
        if self.peek() == Some('?') {
            self.pos += 1;
            match self.peek() {
                Some(':') => {
                    self.pos += 1;
                }
                Some('P') => {
                    // Named group `(?P<name>...)`
                    self.pos += 1;
                    if self.next() != Some('<') {
                        return None;
                    }
                    let mut closed = false;
                    while let Some(ch) = self.next() {
                        if ch == '>' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return None;
                    }
                }
                Some('<') => {
                    // Could be `(?<name>...)` or lookbehind `(?<=...)`/`(?<!...)`
                    self.pos += 1;
                    if matches!(self.peek(), Some('=') | Some('!')) {
                        return None;
                    }
                    let mut closed = false;
                    while let Some(ch) = self.next() {
                        if ch == '>' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return None;
                    }
                }
                Some('i' | 'm' | 's' | 'U' | 'u' | 'R' | 'x' | '-') => {
                    let mut neg = false;
                    loop {
                        match self.next()? {
                            ':' => break,
                            '-' if !neg => neg = true,
                            'i' => group_ci = !neg,
                            'm' | 's' | 'U' | 'u' | 'R' => {}
                            'x' => {
                                if !neg {
                                    return None;
                                }
                            }
                            _ => return None,
                        }
                    }
                }
                _ => return None, // lookahead `(?=`, `(?!`, unknown syntax -> fail-open
            }
        }
        let inner = self.parse_alt(group_ci)?;
        if self.next() != Some(')') {
            return None;
        }
        Some(inner)
    }

    fn skip_char_class(&mut self) -> Option<()> {
        if self.peek() == Some('^') {
            self.pos += 1;
        }
        if self.peek() == Some(']') {
            self.pos += 1;
        }
        let mut depth = 1usize;
        while let Some(ch) = self.next() {
            match ch {
                '\\' => {
                    // Consume escaped char inside class
                    self.next()?;
                }
                '[' => {
                    // Rust regex supports POSIX classes ONLY with `[:name:]` / `[:^name:]`
                    // (NOT `[.` or `[=`, which are nested character classes!).
                    if self.try_skip_posix_class() {
                        continue;
                    }
                    // Nested class (e.g. `[a-z&&[^d-f]]` or `[[.[.]]abc]`)
                    depth += 1;
                    if self.peek() == Some('^') {
                        self.pos += 1;
                    }
                    if self.peek() == Some(']') {
                        self.pos += 1;
                    }
                }
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(());
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Attempts to consume a valid Rust POSIX character class body (`:name:]` or `:^name:]`)
    /// immediately after `[`. Leaves `self.pos` unchanged and returns `false` if not a valid POSIX class.
    fn try_skip_posix_class(&mut self) -> bool {
        if self.peek() != Some(':') {
            return false;
        }
        let mut p = self.pos + 1;
        if self.chars.get(p) == Some(&'^') {
            p += 1;
        }
        let name_start = p;
        while let Some(&ch) = self.chars.get(p) {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                p += 1;
            } else {
                break;
            }
        }
        if p > name_start
            && self.chars.get(p) == Some(&':')
            && self.chars.get(p + 1) == Some(&']')
        {
            self.pos = p + 2;
            true
        } else {
            false
        }
    }

    fn parse_escape(&mut self, ci: bool) -> Option<ExprVal> {
        let c = self.next()?;
        match c {
            // Word boundary assertions: support `\b{start}`, `\b{end}`, `\b{start-half}`, `\b{end-half}`
            'b' | 'B' => {
                if self.peek() == Some('{') {
                    self.pos += 1;
                    let mut closed = false;
                    while let Some(ch) = self.next() {
                        if ch == '}' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return None;
                    }
                }
                Some(ExprVal::Wildcard)
            }
            // Character class / anchor / property escapes -> Wildcard
            'd' | 'D' | 'w' | 'W' | 's' | 'S' | 'A' | 'z' | 'Z' | 'R' | 'X' | 'h' | 'H' | 'v'
            | 'V' | 'n' | 'r' | 'a' | 'e' => Some(ExprVal::Wildcard),
            'p' | 'P' => {
                if self.peek() == Some('{') {
                    self.pos += 1;
                    let mut closed = false;
                    while let Some(ch) = self.next() {
                        if ch == '}' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return None;
                    }
                } else {
                    self.next()?;
                }
                Some(ExprVal::Wildcard)
            }
            't' => Some(ExprVal::ExactLit(vec![b'\t'])),
            'f' => Some(ExprVal::ExactLit(vec![0x0C])),
            'x' => {
                if self.peek() == Some('{') {
                    self.pos += 1;
                    let mut closed = false;
                    while let Some(ch) = self.next() {
                        if ch == '}' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return None;
                    }
                    return Some(ExprVal::Wildcard);
                }
                let h1 = self.next()?.to_digit(16)?;
                let h2 = self.next()?.to_digit(16)?;
                let b = ((h1 << 4) | h2) as u8;
                if b < 0x80 && b != b'\r' && b != b'\n' {
                    Some(ExprVal::ExactLit(vec![b.to_ascii_lowercase()]))
                } else {
                    Some(ExprVal::Wildcard)
                }
            }
            'u' | 'U' => {
                if self.peek() == Some('{') {
                    self.pos += 1;
                    let mut closed = false;
                    while let Some(ch) = self.next() {
                        if ch == '}' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return None;
                    }
                } else {
                    let count = if c == 'u' { 4 } else { 8 };
                    for _ in 0..count {
                        self.next()?;
                    }
                }
                Some(ExprVal::Wildcard)
            }
            '0'..='9' => None, // octal or backref -> fail-open
            // Escaped punctuation/literal char
            other if !other.is_ascii_alphanumeric() => Some(self.char_to_expr(other, ci)),
            _ => None, // unknown letter escape -> fail-open
        }
    }

    /// Parse one or more stacked quantifiers (e.g., `z{2}{0}`, `z{ 0 }`, `z+?`).
    fn parse_stacked_quantifiers(&mut self) -> Option<Quantifier> {
        let mut combined = self.try_parse_quantifier()?;
        while let Some(next_q) = self.try_parse_quantifier() {
            combined = match (combined, next_q) {
                (Quantifier::Optional, _) | (_, Quantifier::Optional) => Quantifier::Optional,
                (Quantifier::ExactOne, q) | (q, Quantifier::ExactOne) => q,
                (Quantifier::AtLeastOne(m1, max1), Quantifier::AtLeastOne(m2, max2)) => {
                    let min_m = m1.saturating_mul(m2);
                    let max_m = match (max1, max2) {
                        (Some(a), Some(b)) => a.checked_mul(b),
                        _ => None,
                    };
                    Quantifier::AtLeastOne(min_m, max_m)
                }
            };
        }
        Some(combined)
    }

    fn try_parse_quantifier(&mut self) -> Option<Quantifier> {
        let q = match self.peek()? {
            '?' => {
                self.pos += 1;
                Quantifier::Optional
            }
            '*' => {
                self.pos += 1;
                Quantifier::Optional
            }
            '+' => {
                self.pos += 1;
                Quantifier::AtLeastOne(1, None)
            }
            '{' => {
                let save = self.pos;
                self.pos += 1;
                while self.peek().is_some_and(|ch| ch.is_whitespace()) {
                    self.pos += 1;
                }
                let mut min_val: u32 = 0;
                let mut has_min = false;
                while let Some(c) = self.peek() {
                    if let Some(d) = c.to_digit(10) {
                        has_min = true;
                        min_val = min_val.saturating_mul(10).saturating_add(d);
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                while self.peek().is_some_and(|ch| ch.is_whitespace()) {
                    self.pos += 1;
                }
                if !has_min {
                    self.pos = save;
                    return None;
                }
                let max_val = if self.peek() == Some(',') {
                    self.pos += 1;
                    while self.peek().is_some_and(|ch| ch.is_whitespace()) {
                        self.pos += 1;
                    }
                    let mut mv: u32 = 0;
                    let mut has_max = false;
                    while let Some(c) = self.peek() {
                        if let Some(d) = c.to_digit(10) {
                            has_max = true;
                            mv = mv.saturating_mul(10).saturating_add(d);
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    while self.peek().is_some_and(|ch| ch.is_whitespace()) {
                        self.pos += 1;
                    }
                    if has_max {
                        Some(mv)
                    } else {
                        None
                    }
                } else {
                    Some(min_val)
                };
                if self.peek() != Some('}') {
                    self.pos = save;
                    return None;
                }
                self.pos += 1;
                if min_val == 0 {
                    Quantifier::Optional
                } else if min_val == 1 && max_val == Some(1) {
                    Quantifier::ExactOne
                } else {
                    Quantifier::AtLeastOne(min_val, max_val)
                }
            }
            _ => return None,
        };
        // Consume optional lazy `?` modifier (e.g. `+?`, `*?`, `??`, `{1,3}?`)
        if self.peek() == Some('?') {
            self.pos += 1;
        }
        Some(q)
    }
}

// ============================================================================
// Delta-Varint Inverted Trigram Index + Per-File Metadata Store
// ============================================================================

#[derive(Clone, Copy, Debug)]
struct TrigramEntry {
    trigram: u32,
    offset: u32,
    byte_len: u32,
    doc_freq: u32,
}

#[inline]
fn encode_varint(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

fn decode_postings(data: &[u8], out: &mut Vec<u32>) {
    let mut prev: u32 = 0;
    let mut i = 0usize;
    let n = data.len();
    while i < n {
        let b = data[i];
        i += 1;
        let delta = if b < 0x80 {
            b as u32
        } else {
            let mut val = (b & 0x7F) as u32;
            let mut shift = 7u32;
            loop {
                if i >= n {
                    break;
                }
                let nb = data[i];
                i += 1;
                val |= ((nb & 0x7F) as u32) << shift;
                if nb < 0x80 || shift >= 28 {
                    break;
                }
                shift += 7;
            }
            val
        };
        prev = prev.wrapping_add(delta);
        out.push(prev);
    }
}

/// Intersect sorted `cands` in-place against a delta-varint encoded sorted posting slice.
fn intersect_postings_in_place(cands: &mut Vec<u32>, data: &[u8]) {
    if cands.is_empty() {
        return;
    }
    let mut write_idx = 0usize;
    let mut ci = 0usize;
    let clen = cands.len();
    let mut prev: u32 = 0;
    let mut i = 0usize;
    let n = data.len();
    let max_cand = cands[clen - 1];

    while i < n && ci < clen {
        let b = data[i];
        i += 1;
        let delta = if b < 0x80 {
            b as u32
        } else {
            let mut val = (b & 0x7F) as u32;
            let mut shift = 7u32;
            loop {
                if i >= n {
                    break;
                }
                let nb = data[i];
                i += 1;
                val |= ((nb & 0x7F) as u32) << shift;
                if nb < 0x80 || shift >= 28 {
                    break;
                }
                shift += 7;
            }
            val
        };
        prev = prev.wrapping_add(delta);
        if prev > max_cand {
            break;
        }
        while ci < clen && cands[ci] < prev {
            ci += 1;
        }
        if ci < clen && cands[ci] == prev {
            cands[write_idx] = prev;
            write_idx += 1;
            ci += 1;
        }
    }
    cands.truncate(write_idx);
}

fn union_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

fn intersect_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

pub struct WorkspaceTrigramIndex {
    /// Timestamp (Unix ns) captured BEFORE reading files during this index build.
    indexed_at_ns: u128,
    /// Aligned 1:1 with `TreeRecord.entries` by `file_id: usize`.
    files: Vec<IndexedFileMeta>,
    /// Lowercase normalized absolute path key (`lru_key`) -> `file_id` (or `u32::MAX` if two
    /// distinct case-sensitive paths in this tree collide under `lru_key`).
    path_to_id: HashMap<Box<str>, u32>,
    /// Sorted trigram directory + 256-bucket prefix table for instant lookup.
    trigram_table: Arc<Vec<TrigramEntry>>,
    prefix_offsets: [u32; 257],
    /// Contiguous delta-LEB128 varint encoded sorted `file_id` lists.
    postings_data: Arc<Vec<u8>>,
    /// Sorted `file_id`s that must NEVER be pruned (overflow, >512KiB, non-UTF-8, UTF-16, symlink, unindexed, case-collision).
    always_scan: Vec<u32>,
    /// True if two distinct paths inside this tree collapsed to the same lowercased `lru_key`.
    has_case_collision: bool,
    /// Fast path: false until any file is marked dirty after index creation.
    dirty_any: AtomicBool,
    /// Bitset of modified `file_id`s (never pruned & excluded from cached `wc -l`).
    dirty_bits: RwLock<Vec<u64>>,
}

impl WorkspaceTrigramIndex {
    /// Register `lkey -> fid` in `path_to_id`; if another file in the same tree already occupies
    /// `lkey` (case-sensitive Windows directory with `Foo.txt` and `foo.txt`), mark BOTH file IDs
    /// `always_scan`, store sentinel `u32::MAX`, and return `true` (collision detected).
    fn insert_path_key(
        path_to_id: &mut HashMap<Box<str>, u32>,
        always_scan: &mut Vec<u32>,
        path: &Path,
        fid: u32,
    ) -> bool {
        let key = lru_key(path).into_boxed_str();
        match path_to_id.get_mut(&key) {
            Some(existing) => {
                if *existing != u32::MAX {
                    always_scan.push(*existing);
                    *existing = u32::MAX;
                }
                always_scan.push(fid);
                true
            }
            None => {
                path_to_id.insert(key, fid);
                false
            }
        }
    }

    pub fn has_case_collision(&self) -> bool {
        self.has_case_collision
    }

    /// Build a compact delta-varint index from per-entry metadata & extracted trigrams.
    /// `entries_paths` and `extracts` MUST have identical length (1:1 with `TreeRecord.entries`).
    pub fn build(
        entries_paths: &[PathBuf],
        extracts: Vec<FileExtract>,
        indexed_at_ns: u128,
    ) -> Self {
        let n = entries_paths.len();
        debug_assert_eq!(n, extracts.len());
        let mut files = Vec::with_capacity(n);
        let mut path_to_id = HashMap::with_capacity(n);
        let mut always_scan = Vec::new();
        let mut has_case_collision = false;
        let mut buckets: Vec<Vec<u64>> = (0..256).map(|_| Vec::new()).collect();

        for (idx, (path, ext)) in entries_paths.iter().zip(extracts).enumerate() {
            let fid = idx as u32;
            if ext.meta.is_file()
                && Self::insert_path_key(&mut path_to_id, &mut always_scan, path, fid)
            {
                has_case_collision = true;
            }
            if ext.meta.is_always_scan() {
                always_scan.push(fid);
            } else if (ext.meta.flags & FILE_FLAG_INDEXED) != 0 {
                for tri in ext.trigrams {
                    let top = ((tri >> 16) & 0xFF) as usize;
                    buckets[top].push(((tri as u64) << 32) | (fid as u64));
                }
            }
            files.push(ext.meta);
        }
        always_scan.sort_unstable();
        always_scan.dedup();

        let (trigram_table, prefix_offsets, postings_data) = Self::encode_buckets(buckets);
        let dirty_words = n.div_ceil(64);
        Self {
            indexed_at_ns,
            files,
            path_to_id,
            trigram_table: Arc::new(trigram_table),
            prefix_offsets,
            postings_data: Arc::new(postings_data),
            always_scan,
            has_case_collision,
            dirty_any: AtomicBool::new(false),
            dirty_bits: RwLock::new(vec![0u64; dirty_words]),
        }
    }

    fn encode_buckets(mut buckets: Vec<Vec<u64>>) -> (Vec<TrigramEntry>, [u32; 257], Vec<u8>) {
        // Sort buckets in parallel when substantial work exists.
        let total_pairs: usize = buckets.iter().map(|b| b.len()).sum();
        if total_pairs >= 32_768 {
            let threads = std::thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(4)
                .min(16);
            let chunk_size = 256usize.div_ceil(threads);
            std::thread::scope(|s| {
                for chunk in buckets.chunks_mut(chunk_size) {
                    s.spawn(move || {
                        for b in chunk {
                            b.sort_unstable();
                        }
                    });
                }
            });
        } else {
            for b in &mut buckets {
                b.sort_unstable();
            }
        }

        let mut trigram_table = Vec::with_capacity(total_pairs / 16 + 64);
        let mut postings_data = Vec::with_capacity(total_pairs + 64);
        let mut prefix_offsets = [0u32; 257];

        for (top, bucket) in buckets.into_iter().enumerate() {
            prefix_offsets[top] = trigram_table.len() as u32;
            let mut i = 0;
            let len = bucket.len();
            while i < len {
                let tri = (bucket[i] >> 32) as u32;
                let off = postings_data.len() as u32;
                let mut prev: u32 = 0;
                let mut df: u32 = 0;
                while i < len && ((bucket[i] >> 32) as u32) == tri {
                    let fid = bucket[i] as u32;
                    if df == 0 || fid != prev {
                        let delta = if df == 0 { fid } else { fid - prev };
                        encode_varint(delta, &mut postings_data);
                        prev = fid;
                        df += 1;
                    }
                    i += 1;
                }
                let byte_len = postings_data.len() as u32 - off;
                trigram_table.push(TrigramEntry {
                    trigram: tri,
                    offset: off,
                    byte_len,
                    doc_freq: df,
                });
            }
        }
        prefix_offsets[256] = trigram_table.len() as u32;
        (trigram_table, prefix_offsets, postings_data)
    }

    /// Build a new `WorkspaceTrigramIndex` by reusing postings from a loaded `DiskIndex`
    /// for all unchanged files (avoiding reading them from disk!) and merging freshly indexed files.
    pub fn build_merged_from_disk(
        disk: &DiskIndex,
        entries_paths: &[PathBuf],
        reuse_map: &[Option<u32>],
        fresh_extracts: Vec<(usize, FileExtract)>,
        indexed_at_ns: u128,
    ) -> Self {
        let n = entries_paths.len();
        debug_assert_eq!(n, reuse_map.len());
        let mut files = vec![IndexedFileMeta::not_file(); n];
        let mut path_to_id = HashMap::with_capacity(n);
        let mut always_scan = Vec::new();
        let mut has_case_collision = false;
        // Map old_id -> new_id for unchanged indexed files
        let mut old_to_new: Vec<u32> = vec![u32::MAX; disk.files.len()];
        let mut any_reused_indexed = false;

        for (new_idx, (path, old_opt)) in entries_paths.iter().zip(reuse_map.iter()).enumerate() {
            let new_fid = new_idx as u32;
            if let Some(old_fid) = *old_opt {
                if let Some((_, meta)) = disk.files.get(old_fid as usize) {
                    let meta = *meta;
                    files[new_idx] = meta;
                    if meta.is_file()
                        && Self::insert_path_key(&mut path_to_id, &mut always_scan, path, new_fid)
                    {
                        has_case_collision = true;
                    }
                    if meta.is_always_scan() {
                        always_scan.push(new_fid);
                    } else if (meta.flags & FILE_FLAG_INDEXED) != 0 {
                        old_to_new[old_fid as usize] = new_fid;
                        any_reused_indexed = true;
                    }
                }
            }
        }

        // Fast zero-rebuild path: exact 1:1 identity mapping (0 added/removed/modified files)!
        if fresh_extracts.is_empty()
            && n == disk.files.len()
            && reuse_map
                .iter()
                .enumerate()
                .all(|(i, o)| *o == Some(i as u32))
        {
            always_scan.sort_unstable();
            always_scan.dedup();
            let dirty_words = n.div_ceil(64);
            return Self {
                indexed_at_ns: disk.indexed_at_ns.max(indexed_at_ns),
                files,
                path_to_id,
                trigram_table: Arc::clone(&disk.trigram_table),
                prefix_offsets: disk.prefix_offsets,
                postings_data: Arc::clone(&disk.postings_data),
                always_scan,
                has_case_collision,
                dirty_any: AtomicBool::new(false),
                dirty_bits: RwLock::new(vec![0u64; dirty_words]),
            };
        }

        let mut buckets: Vec<Vec<u64>> = (0..256).map(|_| Vec::new()).collect();
        if any_reused_indexed {
            let mut decoded = Vec::new();
            for entry in disk.trigram_table.iter() {
                let start = entry.offset as usize;
                let end = start + entry.byte_len as usize;
                decoded.clear();
                decode_postings(&disk.postings_data[start..end], &mut decoded);
                let top = ((entry.trigram >> 16) & 0xFF) as usize;
                let tri_hi = (entry.trigram as u64) << 32;
                let b = &mut buckets[top];
                for &old_fid in &decoded {
                    if let Some(&new_fid) = old_to_new.get(old_fid as usize) {
                        if new_fid != u32::MAX {
                            b.push(tri_hi | (new_fid as u64));
                        }
                    }
                }
            }
        }

        for (new_idx, ext) in fresh_extracts {
            let new_fid = new_idx as u32;
            files[new_idx] = ext.meta;
            if ext.meta.is_file()
                && Self::insert_path_key(
                    &mut path_to_id,
                    &mut always_scan,
                    &entries_paths[new_idx],
                    new_fid,
                )
            {
                has_case_collision = true;
            }
            if ext.meta.is_always_scan() {
                always_scan.push(new_fid);
            } else if (ext.meta.flags & FILE_FLAG_INDEXED) != 0 {
                for tri in ext.trigrams {
                    let top = ((tri >> 16) & 0xFF) as usize;
                    buckets[top].push(((tri as u64) << 32) | (new_fid as u64));
                }
            }
        }
        always_scan.sort_unstable();
        always_scan.dedup();

        let (trigram_table, prefix_offsets, postings_data) = Self::encode_buckets(buckets);
        let dirty_words = n.div_ceil(64);
        Self {
            indexed_at_ns,
            files,
            path_to_id,
            trigram_table: Arc::new(trigram_table),
            prefix_offsets,
            postings_data: Arc::new(postings_data),
            always_scan,
            has_case_collision,
            dirty_any: AtomicBool::new(false),
            dirty_bits: RwLock::new(vec![0u64; dirty_words]),
        }
    }

    pub fn has_any_dirty(&self) -> bool {
        self.dirty_any.load(Ordering::Acquire)
    }

    pub fn mark_dirty_lkeys(&self, lkeys: &[String]) {
        if lkeys.is_empty() {
            return;
        }
        let mut fids = Vec::new();
        for k in lkeys {
            if let Some(&fid) = self.path_to_id.get(k.as_str()) {
                if fid != u32::MAX {
                    fids.push(fid);
                }
            }
        }
        if fids.is_empty() {
            return;
        }
        let mut bits = self.dirty_bits.write();
        for fid in fids {
            let idx = (fid as usize) / 64;
            let bit = 1u64 << ((fid as usize) % 64);
            if idx < bits.len() {
                bits[idx] |= bit;
            }
        }
        self.dirty_any.store(true, Ordering::Release);
    }

    /// Look up cached `(line_count, byte_size)` for a clean, non-dirty file by its `lru_key`.
    pub fn get_clean_line_count(&self, lkey: &str) -> Option<(usize, usize)> {
        let &fid = self.path_to_id.get(lkey)?;
        if fid == u32::MAX {
            return None;
        }
        if self.dirty_any.load(Ordering::Acquire) {
            let bits = self.dirty_bits.read();
            let idx = (fid as usize) / 64;
            let bit = 1u64 << ((fid as usize) % 64);
            if idx < bits.len() && (bits[idx] & bit) != 0 {
                return None;
            }
        }
        let meta = self.files.get(fid as usize)?;
        if meta.has_line_count() {
            Some((meta.line_count as usize, meta.size as usize))
        } else {
            None
        }
    }

    /// Evaluate a `TrigramQuery` against this index.
    /// Returns `None` if the query cannot prune (scan all entries), or `Some(sorted_candidate_file_ids)`.
    /// Always includes `always_scan` and any dirty `file_id`s (0 false negatives).
    pub fn evaluate(&self, query: &TrigramQuery) -> Option<Vec<u32>> {
        let mut cands = eval_query_tables(
            &self.trigram_table,
            &self.prefix_offsets,
            &self.postings_data,
            query,
        )?;
        if !self.always_scan.is_empty() {
            cands = union_sorted(&cands, &self.always_scan);
        }
        if self.dirty_any.load(Ordering::Acquire) {
            let bits = self.dirty_bits.read();
            let mut dirty_ids = Vec::new();
            for (word_idx, &w) in bits.iter().enumerate() {
                let mut rem = w;
                while rem != 0 {
                    let tz = rem.trailing_zeros() as usize;
                    let fid = (word_idx * 64 + tz) as u32;
                    if (fid as usize) < self.files.len() {
                        dirty_ids.push(fid);
                    }
                    rem &= rem - 1;
                }
            }
            if !dirty_ids.is_empty() {
                cands = union_sorted(&cands, &dirty_ids);
            }
        }
        Some(cands)
    }

    /// Serialize this index alongside its relative paths into the checksummed `.fidx` binary format.
    pub fn serialize_to_bytes(&self, rel_paths: &[String]) -> Option<Vec<u8>> {
        if rel_paths.len() != self.files.len() || self.has_any_dirty() {
            return None;
        }
        let header_size = 8 + 4 * 6 + 16 + 64; // magic + 6 u32s + indexed_at_ns(u128) + 64-byte hex sha256
        let est_payload = self.postings_data.len()
            + self.trigram_table.len() * 16
            + self.always_scan.len() * 4
            + rel_paths.iter().map(|s| s.len() + 49).sum::<usize>();
        if header_size + est_payload > MAX_DISK_INDEX_BYTES {
            return None;
        }

        let mut buf = Vec::with_capacity(header_size + est_payload);
        buf.extend_from_slice(&INDEX_MAGIC);
        buf.extend_from_slice(&INDEX_VERSION.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved flags
        buf.extend_from_slice(&(self.files.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(self.trigram_table.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(self.postings_data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(self.always_scan.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.indexed_at_ns.to_le_bytes());
        let hash_pos = buf.len();
        buf.extend_from_slice(&[0u8; 64]);

        let payload_start = buf.len();
        for (rel, meta) in rel_paths.iter().zip(self.files.iter()) {
            let rb = rel.as_bytes();
            buf.extend_from_slice(&(rb.len() as u32).to_le_bytes());
            buf.extend_from_slice(rb);
            buf.extend_from_slice(&meta.size.to_le_bytes());
            buf.extend_from_slice(&meta.mtime_ns.to_le_bytes());
            buf.extend_from_slice(&meta.change_time.to_le_bytes());
            buf.extend_from_slice(&meta.file_id.to_le_bytes());
            buf.extend_from_slice(&meta.line_count.to_le_bytes());
            buf.push(meta.flags);
        }
        for e in self.trigram_table.iter() {
            buf.extend_from_slice(&e.trigram.to_le_bytes());
            buf.extend_from_slice(&e.offset.to_le_bytes());
            buf.extend_from_slice(&e.byte_len.to_le_bytes());
            buf.extend_from_slice(&e.doc_freq.to_le_bytes());
        }
        buf.extend_from_slice(&self.postings_data);
        for &fid in &self.always_scan {
            buf.extend_from_slice(&fid.to_le_bytes());
        }

        let digest = sha256_bytes(&buf[payload_start..]).ok()?;
        let db = digest.as_bytes();
        if db.len() != 64 {
            return None;
        }
        buf[hash_pos..hash_pos + 64].copy_from_slice(db);
        Some(buf)
    }
}

#[inline]
fn lookup_trigram_in(
    table: &[TrigramEntry],
    prefix_offsets: &[u32; 257],
    tri: u32,
) -> Option<TrigramEntry> {
    let top = ((tri >> 16) & 0xFF) as usize;
    let lo = prefix_offsets[top] as usize;
    let hi = prefix_offsets[top + 1] as usize;
    let slice = &table[lo..hi];
    slice
        .binary_search_by_key(&tri, |e| e.trigram)
        .ok()
        .map(|i| slice[i])
}

fn eval_query_tables(
    table: &[TrigramEntry],
    prefix_offsets: &[u32; 257],
    postings_data: &[u8],
    query: &TrigramQuery,
) -> Option<Vec<u32>> {
    match query {
        TrigramQuery::All => None,
        TrigramQuery::Trigrams(tris) => {
            if tris.is_empty() {
                return None;
            }
            let mut entries = Vec::with_capacity(tris.len());
            for &tri in tris {
                let Some(e) = lookup_trigram_in(table, prefix_offsets, tri) else {
                    // Required trigram appears in ZERO indexed files!
                    return Some(Vec::new());
                };
                entries.push(e);
            }
            entries.sort_unstable_by_key(|e| e.doc_freq);
            let first = entries[0];
            let mut cands = Vec::with_capacity(first.doc_freq as usize);
            decode_postings(
                &postings_data[first.offset as usize..(first.offset + first.byte_len) as usize],
                &mut cands,
            );
            for e in &entries[1..] {
                if cands.is_empty() {
                    break;
                }
                intersect_postings_in_place(
                    &mut cands,
                    &postings_data[e.offset as usize..(e.offset + e.byte_len) as usize],
                );
            }
            Some(cands)
        }
        TrigramQuery::And(children) => {
            let mut acc: Option<Vec<u32>> = None;
            for ch in children {
                let Some(sub) = eval_query_tables(table, prefix_offsets, postings_data, ch) else {
                    continue;
                };
                acc = Some(match acc {
                    None => sub,
                    Some(prev) => intersect_sorted(&prev, &sub),
                });
                if acc.as_ref().is_some_and(|v| v.is_empty()) {
                    return Some(Vec::new());
                }
            }
            acc
        }
        TrigramQuery::Or(children) => {
            let mut acc: Vec<u32> = Vec::new();
            for ch in children {
                let sub = eval_query_tables(table, prefix_offsets, postings_data, ch)?;
                if acc.is_empty() {
                    acc = sub;
                } else if !sub.is_empty() {
                    acc = union_sorted(&acc, &sub);
                }
            }
            Some(acc)
        }
    }
}

// ============================================================================
// Persistent Disk Index (.fidx) Loading & Atomic Saving
// ============================================================================

pub struct DiskIndex {
    pub indexed_at_ns: u128,
    pub files: Vec<(String, IndexedFileMeta)>,
    pub rel_to_id: HashMap<String, u32>,
    trigram_table: Arc<Vec<TrigramEntry>>,
    prefix_offsets: [u32; 257],
    postings_data: Arc<Vec<u8>>,
    always_scan: Vec<u32>,
}

impl DiskIndex {
    /// Evaluate a `TrigramQuery` against the loaded disk index, returning a boolean bitset
    /// indexed by `old_file_id` (`true` = candidate that must be read & searched).
    /// Returns `None` if query cannot prune (all files are candidates).
    pub fn evaluate_bitset(&self, query: &TrigramQuery) -> Option<Vec<bool>> {
        let mut cands = eval_query_tables(
            &self.trigram_table,
            &self.prefix_offsets,
            &self.postings_data,
            query,
        )?;
        if !self.always_scan.is_empty() {
            cands = union_sorted(&cands, &self.always_scan);
        }
        let mut bits = vec![false; self.files.len()];
        for fid in cands {
            if let Some(slot) = bits.get_mut(fid as usize) {
                *slot = true;
            }
        }
        Some(bits)
    }

    pub fn deserialize(data: &[u8]) -> Option<Self> {
        let header_size = 8 + 4 * 6 + 16 + 64;
        if data.len() < header_size || data.len() > MAX_DISK_INDEX_BYTES {
            return None;
        }
        if data[..8] != INDEX_MAGIC {
            return None;
        }
        let rd_u32 = |pos: usize| -> Option<u32> {
            Some(u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?))
        };
        let rd_u64 = |pos: usize| -> Option<u64> {
            Some(u64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?))
        };
        let rd_u128 = |pos: usize| -> Option<u128> {
            Some(u128::from_le_bytes(
                data.get(pos..pos + 16)?.try_into().ok()?,
            ))
        };

        let version = rd_u32(8)?;
        if version != INDEX_VERSION {
            return None;
        }
        let _flags = rd_u32(12)?;
        let num_files = rd_u32(16)? as usize;
        let num_trigrams = rd_u32(20)? as usize;
        let postings_len = rd_u32(24)? as usize;
        let always_scan_len = rd_u32(28)? as usize;
        let indexed_at_ns = rd_u128(32)?;
        let expected_hash = &data[48..112];

        let actual_hash = sha256_bytes(&data[112..]).ok()?;
        if actual_hash.as_bytes() != expected_hash {
            return None;
        }

        let mut pos = 112usize;
        let mut files = Vec::with_capacity(num_files.min(300_000));
        let mut rel_to_id = HashMap::with_capacity(num_files.min(300_000));
        for fid in 0..num_files {
            let rel_len = rd_u32(pos)? as usize;
            pos = pos.checked_add(4)?;
            let rel_bytes = data.get(pos..pos.checked_add(rel_len)?)?;
            let rel = std::str::from_utf8(rel_bytes).ok()?.to_string();
            pos += rel_len;
            let size = rd_u64(pos)?;
            pos = pos.checked_add(8)?;
            let mtime_ns = rd_u128(pos)?;
            pos = pos.checked_add(16)?;
            let change_time = i64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?);
            pos = pos.checked_add(8)?;
            let file_id = rd_u64(pos)?;
            pos = pos.checked_add(8)?;
            let line_count = rd_u32(pos)?;
            pos = pos.checked_add(4)?;
            let flags = *data.get(pos)?;
            pos = pos.checked_add(1)?;
            rel_to_id.insert(rel.clone(), fid as u32);
            files.push((
                rel,
                IndexedFileMeta {
                    size,
                    mtime_ns,
                    change_time,
                    file_id,
                    line_count,
                    flags,
                },
            ));
        }

        let trigram_bytes = num_trigrams.checked_mul(16)?;
        if pos.checked_add(trigram_bytes)? > data.len() {
            return None;
        }
        let mut trigram_table = Vec::with_capacity(num_trigrams);
        let mut prefix_offsets = [0u32; 257];
        let mut cur_top = 0usize;
        let mut prev_tri: Option<u32> = None;

        for idx in 0..num_trigrams {
            let trigram = rd_u32(pos)?;
            let offset = rd_u32(pos + 4)?;
            let byte_len = rd_u32(pos + 8)?;
            let doc_freq = rd_u32(pos + 12)?;
            pos += 16;

            if let Some(pt) = prev_tri {
                if trigram <= pt {
                    return None; // must be strictly sorted
                }
            }
            prev_tri = Some(trigram);

            let end_off = (offset as usize).checked_add(byte_len as usize)?;
            if end_off > postings_len {
                return None;
            }
            let top = ((trigram >> 16) & 0xFF) as usize;
            while cur_top <= top {
                prefix_offsets[cur_top] = idx as u32;
                cur_top += 1;
            }
            trigram_table.push(TrigramEntry {
                trigram,
                offset,
                byte_len,
                doc_freq,
            });
        }
        while cur_top <= 256 {
            prefix_offsets[cur_top] = num_trigrams as u32;
            cur_top += 1;
        }

        let postings_end = pos.checked_add(postings_len)?;
        let postings_data = data.get(pos..postings_end)?.to_vec();
        pos = postings_end;

        // Semantically validate every posting list: complete varints, strictly increasing
        // file IDs in `0..num_files`, and exact `doc_freq` count match (parallelized on large indexes).
        let num_files_u32 = num_files as u32;
        if trigram_table.len() >= 4096 {
            let workers = std::thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(4)
                .min(16);
            let chunk_size = trigram_table.len().div_ceil(workers);
            let valid = AtomicBool::new(true);
            let pd_ref = postings_data.as_slice();
            std::thread::scope(|s| {
                for chunk in trigram_table.chunks(chunk_size) {
                    let valid_ref = &valid;
                    s.spawn(move || {
                        for e in chunk {
                            if !valid_ref.load(Ordering::Relaxed) {
                                return;
                            }
                            let slice = &pd_ref[e.offset as usize..(e.offset + e.byte_len) as usize];
                            if !validate_posting_slice(slice, num_files_u32, e.doc_freq) {
                                valid_ref.store(false, Ordering::Relaxed);
                                return;
                            }
                        }
                    });
                }
            });
            if !valid.load(Ordering::Acquire) {
                return None;
            }
        } else {
            for e in &trigram_table {
                let slice = &postings_data[e.offset as usize..(e.offset + e.byte_len) as usize];
                if !validate_posting_slice(slice, num_files_u32, e.doc_freq) {
                    return None;
                }
            }
        }

        let always_bytes = always_scan_len.checked_mul(4)?;
        if pos.checked_add(always_bytes)? != data.len() {
            return None;
        }
        let mut always_scan = Vec::with_capacity(always_scan_len);
        let mut prev_as: Option<u32> = None;
        for _ in 0..always_scan_len {
            let fid = rd_u32(pos)?;
            pos += 4;
            if (fid as usize) >= num_files {
                return None;
            }
            if let Some(p) = prev_as {
                if fid <= p {
                    return None;
                }
            }
            prev_as = Some(fid);
            always_scan.push(fid);
        }

        Some(Self {
            indexed_at_ns,
            files,
            rel_to_id,
            trigram_table: Arc::new(trigram_table),
            prefix_offsets,
            postings_data: Arc::new(postings_data),
            always_scan,
        })
    }
}

fn validate_posting_slice(data: &[u8], num_files: u32, expected_df: u32) -> bool {
    let mut prev: u32 = 0;
    let mut count: u32 = 0;
    let mut i = 0usize;
    let n = data.len();
    while i < n {
        let b = data[i];
        i += 1;
        let delta = if b < 0x80 {
            b as u32
        } else {
            let mut val = (b & 0x7F) as u32;
            let mut shift = 7u32;
            loop {
                if i >= n || shift > 28 {
                    return false; // truncated or overflowing varint
                }
                let nb = data[i];
                i += 1;
                if shift == 28 && (nb & 0xF0) != 0 {
                    return false; // overflows u32
                }
                val |= ((nb & 0x7F) as u32) << shift;
                if nb < 0x80 {
                    break;
                }
                shift += 7;
            }
            val
        };
        if count > 0 && delta == 0 {
            return false; // non-increasing duplicate fid
        }
        let Some(fid) = prev.checked_add(delta) else {
            return false;
        };
        if fid >= num_files {
            return false;
        }
        prev = fid;
        count = count.saturating_add(1);
    }
    count == expected_df
}

pub fn index_cache_dir() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("FASTSH_IDX_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("TEMP"))
        .map(PathBuf::from)?;
    Some(base.join("fastsh").join("cache").join("idx"))
}

pub fn index_file_path(
    canon_root: &Path,
    id: DirectoryId,
    hidden: bool,
    no_ignore: bool,
    max_depth: Option<usize>,
) -> Option<PathBuf> {
    let dir = index_cache_dir()?;
    // Key on exact canonical path casing (NTFS `GetFinalPathNameByHandleW` normalizes normal
    // case-insensitive paths while preserving distinct casing on case-sensitive Windows dirs).
    let canon_str = canon_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    let key = format!(
        "v{INDEX_VERSION}|{:x}:{:x}|{}|h={}|ni={}|d={}",
        id.0,
        id.1,
        canon_str,
        u8::from(hidden),
        u8::from(no_ignore),
        max_depth.map(|d| d.to_string()).unwrap_or_default()
    );
    let digest = sha256_bytes(key.as_bytes()).ok()?;
    let prefix = digest.get(..32).unwrap_or(&digest);
    Some(dir.join(format!("{prefix}.fidx")))
}

pub fn load_disk_index(
    canon_root: &Path,
    hidden: bool,
    no_ignore: bool,
    max_depth: Option<usize>,
) -> Option<DiskIndex> {
    let id = DirectoryId::at(canon_root)?;
    let path = index_file_path(canon_root, id, hidden, no_ignore, max_depth)?;
    let meta = fs::metadata(&path).ok()?;
    if meta.len() as usize > MAX_DISK_INDEX_BYTES {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    DiskIndex::deserialize(&bytes)
}

pub fn save_disk_index(
    canon_root: &Path,
    id: DirectoryId,
    hidden: bool,
    no_ignore: bool,
    max_depth: Option<usize>,
    bytes: &[u8],
) {
    let Some(path) = index_file_path(canon_root, id, hidden, no_ignore, max_depth) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
        gc_disk_index_dir(parent);
    }
    let _ = write_atomic_safe(&path, bytes, None, false);
}

fn is_owned_fidx_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some(stem) = name.strip_suffix(".fidx") else {
        return false;
    };
    if stem.len() != 32
        || !stem
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 12];
    if f.read_exact(&mut hdr).is_err() || hdr[..8] != INDEX_MAGIC {
        return false;
    }
    let ver = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    (1..=INDEX_VERSION).contains(&ver)
}

fn gc_disk_index_dir(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(PathBuf, u64, u64)> = Vec::new();
    let mut total: u64 = 0;
    for ent in rd.flatten() {
        let p = ent.path();
        if !is_owned_fidx_file(&p) {
            continue;
        }
        if let Ok(m) = ent.metadata() {
            let sz = m.len();
            let mt = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            total = total.saturating_add(sz);
            entries.push((p, sz, mt));
        }
    }
    if total <= MAX_DISK_CACHE_TOTAL_BYTES {
        return;
    }
    entries.sort_by_key(|(_, _, mt)| *mt);
    for (p, sz, _) in entries {
        if total <= MAX_DISK_CACHE_TOTAL_BYTES * 3 / 4 {
            break;
        }
        if fs::remove_file(&p).is_ok() {
            total = total.saturating_sub(sz);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_single_doc(doc: &[u8], query: &TrigramQuery) -> bool {
        let mut scratch = TrigramScratch::new();
        let ext = extract_file_index(doc, doc.len() as u64, 1, 1, 1, &mut scratch);
        let idx = WorkspaceTrigramIndex::build(&[PathBuf::from("test.txt")], vec![ext], 10);
        match idx.evaluate(query) {
            None => true,
            Some(cands) => cands.contains(&0),
        }
    }

    #[test]
    fn regex_optional_last_char_never_drops_match() {
        // `foo?` matches "fo"! Must NOT require trigram "foo".
        let q = TrigramQuery::from_regex("foo?", false);
        assert!(q.is_all(), "foo? should yield All, got {q:?}");
        assert!(eval_single_doc(b"just fo here", &q));

        // `foob*` requires "foo" (NOT "oob").
        let q2 = TrigramQuery::from_regex("foob*", false);
        assert!(eval_single_doc(b"only foo here", &q2));
        assert!(!eval_single_doc(b"nothing matching", &q2));

        // `foo{0,2}` matches "fo" -> All.
        let q3 = TrigramQuery::from_regex("foo{0,2}", false);
        assert!(q3.is_all());

        // `foo{1,2}` requires "foo".
        let q4 = TrigramQuery::from_regex("foo{1,2}", false);
        assert!(eval_single_doc(b"only foo here", &q4));
        assert!(!eval_single_doc(b"only fo here", &q4));
    }

    #[test]
    fn regex_short_alternation_branch_yields_all() {
        let q = TrigramQuery::from_regex("ab|longliteral", false);
        assert!(q.is_all());
        assert!(eval_single_doc(b"contains ab only", &q));

        let q2 = TrigramQuery::from_regex("alpha|beta_long", false);
        assert!(!q2.is_all());
        assert!(eval_single_doc(b"has alpha here", &q2));
        assert!(eval_single_doc(b"has beta_long here", &q2));
        assert!(!eval_single_doc(b"neither word here", &q2));
    }

    #[test]
    fn regex_plus_quantifier_soundness() {
        let q = TrigramQuery::from_regex("foob+ar", false);
        assert!(eval_single_doc(b"foobar", &q));
        assert!(eval_single_doc(b"foobbbbar", &q));
        assert!(!eval_single_doc(b"fooar", &q));
    }

    #[test]
    fn unicode_case_fold_traps_never_false_negative() {
        // U+212A Kelvin sign matches (?i)k in Rust regex -> file marked always_scan!
        let doc_kelvin = "foo\u{212A}bar".as_bytes();
        let q = TrigramQuery::from_regex("fookbar", true);
        assert!(eval_single_doc(doc_kelvin, &q));

        // U+017F long s matches (?i)s in Rust regex -> file marked always_scan!
        let doc_longs = "cla\u{017F}s".as_bytes();
        let q2 = TrigramQuery::from_regex("class", true);
        assert!(eval_single_doc(doc_longs, &q2));

        // Non-ASCII accented char under -i
        let doc_cafe = "CAFÉ_TOKEN".as_bytes();
        let q3 = TrigramQuery::from_fixed_string("café_token", true);
        assert!(eval_single_doc(doc_cafe, &q3));
    }

    #[test]
    fn verbose_regex_bails_out_safely() {
        let q = TrigramQuery::from_regex("(?x) f o o b a r", false);
        assert!(q.is_all());
    }

    #[test]
    fn disk_roundtrip_and_corruption_rejection() {
        let mut scratch = TrigramScratch::new();
        let docs = [
            (PathBuf::from("a.py"), b"class QuerySet:\n    pass\n".as_slice()),
            (PathBuf::from("b.py"), b"def helper():\n    return 1\n".as_slice()),
        ];
        let extracts: Vec<_> = docs
            .iter()
            .enumerate()
            .map(|(i, (_, b))| {
                extract_file_index(b, b.len() as u64, 12345, 10000, (i + 1) as u64, &mut scratch)
            })
            .collect();
        let paths: Vec<_> = docs.iter().map(|(p, _)| p.clone()).collect();
        let rels = vec!["a.py".to_string(), "b.py".to_string()];
        let idx = WorkspaceTrigramIndex::build(&paths, extracts, 20000);

        let bytes = idx.serialize_to_bytes(&rels).expect("serialize");
        let loaded = DiskIndex::deserialize(&bytes).expect("deserialize");
        assert_eq!(loaded.files.len(), 2);
        assert_eq!(loaded.files[0].1.line_count, 2);

        let q = TrigramQuery::from_fixed_string("QuerySet", false);
        let bits = loaded.evaluate_bitset(&q).expect("pruned");
        assert_eq!(bits, vec![true, false]);

        // Flip 1 byte -> checksum MUST reject!
        let mut corrupt = bytes.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        assert!(DiskIndex::deserialize(&corrupt).is_none());

        // Truncate -> MUST reject!
        assert!(DiskIndex::deserialize(&bytes[..bytes.len() / 2]).is_none());
    }

    #[test]
    fn regex_word_boundary_braced_never_drops_match() {
        for pat in [r"\b{start}foo", r"\b{end}foo", r"\b{start-half}foo"] {
            let q = TrigramQuery::from_regex(pat, false);
            assert!(eval_single_doc(b"foo", &q), "pattern {pat} dropped match");
        }
    }

    #[test]
    fn regex_spaced_and_stacked_quantifiers_never_drop_match() {
        for pat in [
            "fooz{ 0 }",
            "fooz{ 0 , 2 }",
            "fooz{2}{0}",
            "fooz{2}?{0}",
            "fooz{\u{2003}0}",
            "fooz{\u{00a0}0}",
            "fooz{\u{000b}0}",
            "fooz{\u{2003}0\u{2003},\u{2003}2\u{2003}}",
        ] {
            let q = TrigramQuery::from_regex(pat, false);
            assert!(eval_single_doc(b"foo", &q), "pattern {pat:?} dropped match");
        }
    }

    #[test]
    fn regex_inline_flag_persists_across_alternation() {
        let q = TrigramQuery::from_regex("(?i)bar|\u{00e9}t\u{00e9}", false);
        assert!(
            eval_single_doc("\u{00c9}t\u{00e9}".as_bytes(), &q),
            "(?i) must persist across `|` to second branch"
        );
    }

    #[test]
    fn regex_smart_case_named_group_does_not_disable_ci() {
        let q = TrigramQuery::from_patterns(
            &["(?P<A>\u{00e9}t\u{00e9})".to_string()],
            false,
            None,
            false,
            false,
            false,
        );
        assert!(
            eval_single_doc("\u{00c9}t\u{00e9}".as_bytes(), &q),
            "uppercase capture group name must not force case-sensitive non-ASCII matching"
        );
    }

    #[test]
    fn regex_nested_bracket_class_dot_and_posix_never_drop_match() {
        for pat in ["[[.[.]]abc]", "[[=a=]abc]", "[[:alpha:]abc]"] {
            let q = TrigramQuery::from_regex(pat, false);
            assert!(eval_single_doc(b"a", &q), "pattern {pat} dropped match");
        }
    }

    #[test]
    fn owned_fidx_check_protects_unrelated_files() {
        let tmp = std::env::temp_dir().join(format!(
            "fastsh_fidx_own_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let unrelated = tmp.join("archive.fidx");
        fs::write(&unrelated, b"FSHIDX01\x02\x00\x00\x00not-hash-name").unwrap();
        assert!(!is_owned_fidx_file(&unrelated));

        let wrong_magic = tmp.join("0123456789abcdef0123456789abcdef.fidx");
        fs::write(&wrong_magic, b"NOTMAGIC\x02\x00\x00\x00payload").unwrap();
        assert!(!is_owned_fidx_file(&wrong_magic));

        let owned = tmp.join("fedcba9876543210fedcba9876543210.fidx");
        let mut good = Vec::new();
        good.extend_from_slice(&INDEX_MAGIC);
        good.extend_from_slice(&INDEX_VERSION.to_le_bytes());
        good.extend_from_slice(b"rest");
        fs::write(&owned, &good).unwrap();
        assert!(is_owned_fidx_file(&owned));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn deserialize_rejects_forged_checksum_valid_bad_postings() {
        let build_forged = |postings: &[u8], doc_freq: u32, always_scan: &[u32]| -> Vec<u8> {
            let mut payload = Vec::new();
            // 1 file: "a.txt"
            payload.extend_from_slice(&5u32.to_le_bytes());
            payload.extend_from_slice(b"a.txt");
            payload.extend_from_slice(&4u64.to_le_bytes()); // size
            payload.extend_from_slice(&1u128.to_le_bytes()); // mtime
            payload.extend_from_slice(&1i64.to_le_bytes()); // change_time
            payload.extend_from_slice(&1u64.to_le_bytes()); // file_id
            payload.extend_from_slice(&1u32.to_le_bytes()); // line_count
            payload.push(FILE_FLAG_IS_FILE | FILE_FLAG_INDEXED | FILE_FLAG_LINE_COUNT_VALID);
            // 1 trigram entry
            payload.extend_from_slice(&pack_trigram(b'a', b'b', b'c').to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes()); // offset
            payload.extend_from_slice(&(postings.len() as u32).to_le_bytes());
            payload.extend_from_slice(&doc_freq.to_le_bytes());
            payload.extend_from_slice(postings);
            for &fid in always_scan {
                payload.extend_from_slice(&fid.to_le_bytes());
            }

            let digest = sha256_bytes(&payload).unwrap();
            let mut buf = Vec::new();
            buf.extend_from_slice(&INDEX_MAGIC);
            buf.extend_from_slice(&INDEX_VERSION.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&1u32.to_le_bytes()); // num_files
            buf.extend_from_slice(&1u32.to_le_bytes()); // num_trigrams
            buf.extend_from_slice(&(postings.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(always_scan.len() as u32).to_le_bytes());
            buf.extend_from_slice(&100u128.to_le_bytes()); // indexed_at_ns
            buf.extend_from_slice(digest.as_bytes());
            buf.extend_from_slice(&payload);
            buf
        };

        // Valid baseline: fid=0, df=1
        assert!(DiskIndex::deserialize(&build_forged(&[0], 1, &[])).is_some());
        // Out-of-range fid=1 when num_files=1
        assert!(DiskIndex::deserialize(&build_forged(&[1], 1, &[])).is_none());
        // Truncated varint (high bit set at end)
        assert!(DiskIndex::deserialize(&build_forged(&[0x80], 1, &[])).is_none());
        // Mismatched doc_freq (says 2, only 1 fid)
        assert!(DiskIndex::deserialize(&build_forged(&[0], 2, &[])).is_none());
        // Non-increasing duplicate fid (delta=0 after first fid)
        assert!(DiskIndex::deserialize(&build_forged(&[0, 0], 2, &[])).is_none());
        // Duplicate/out-of-range always_scan
        assert!(DiskIndex::deserialize(&build_forged(&[0], 1, &[1])).is_none());
        assert!(DiskIndex::deserialize(&build_forged(&[0], 1, &[0, 0])).is_none());
    }

    #[test]
    fn case_distinct_disk_keys_and_in_tree_collision_safety() {
        let id = DirectoryId(1, 2);
        let p_upper = index_file_path(Path::new(r"C:\case_root\A"), id, false, false, None);
        let p_lower = index_file_path(Path::new(r"C:\case_root\a"), id, false, false, None);
        for replacement in [DirectoryId(1, 3), DirectoryId(2, 2)] {
            assert_ne!(
                p_upper,
                index_file_path(
                    Path::new(r"C:\case_root\A"),
                    replacement,
                    false,
                    false,
                    None
                )
            );
        }
        assert!(p_upper.is_some() && p_lower.is_some());
        assert_ne!(
            p_upper, p_lower,
            "case-distinct canonical roots must not share the same .fidx filename"
        );

        let mut scratch = TrigramScratch::new();
        let paths = vec![
            PathBuf::from(r"C:\case_root\Foo.txt"),
            PathBuf::from(r"C:\case_root\foo.txt"),
        ];
        let exts = vec![
            extract_file_index(b"alpha_one\n", 10, 1, 1, 1, &mut scratch),
            extract_file_index(b"beta_two\nline2\n", 15, 1, 1, 2, &mut scratch),
        ];
        let idx = WorkspaceTrigramIndex::build(&paths, exts, 100);
        // Colliding keys must NOT serve cached line counts and must NEVER be pruned.
        assert!(idx.get_clean_line_count(&lru_key(&paths[0])).is_none());
        let q = TrigramQuery::from_fixed_string("alpha_one", false);
        let cands = idx.evaluate(&q).unwrap();
        assert!(cands.contains(&0) && cands.contains(&1));
    }

    #[test]
    fn not_file_excluded_from_counts_and_dirty_index_refuses_serialization() {
        let mut scratch = TrigramScratch::new();
        let paths = vec![PathBuf::from(r"C:\r\dir_now"), PathBuf::from(r"C:\r\ok.txt")];
        let exts = vec![
            FileExtract {
                meta: IndexedFileMeta::not_file(),
                trigrams: Vec::new(),
            },
            extract_file_index(b"hello_world\n", 12, 1, 1, 2, &mut scratch),
        ];
        let idx = WorkspaceTrigramIndex::build(&paths, exts, 100);
        assert!(idx.get_clean_line_count(&lru_key(&paths[0])).is_none());
        assert_eq!(idx.get_clean_line_count(&lru_key(&paths[1])), Some((1, 12)));

        let rels = vec!["dir_now".to_string(), "ok.txt".to_string()];
        assert!(idx.serialize_to_bytes(&rels).is_some());
        idx.mark_dirty_lkeys(&[lru_key(&paths[1])]);
        assert!(idx.has_any_dirty());
        assert!(idx.serialize_to_bytes(&rels).is_none());
    }
}
