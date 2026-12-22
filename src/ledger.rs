use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crate::shell::fence::{canonicalize_clean, paths_equal_ci};

pub const SPILL_LEDGER_CAPACITY: usize = 64;

#[derive(Clone, Debug)]
pub struct SpillEntry {
    pub id: u64,
    pub path: PathBuf,
    pub canon_path: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SpillLookup {
    Found(PathBuf),
    Expired(u64),
    Unknown(u64),
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParsedSpillToken {
    Valid(u64),
    Invalid(String),
}

struct SpillLedger {
    entries: VecDeque<SpillEntry>,
    next_id: Option<u64>,
    max_issued: u64,
}

impl SpillLedger {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(SPILL_LEDGER_CAPACITY),
            next_id: Some(1),
            max_issued: 0,
        }
    }

    #[cfg(test)]
    fn with_next_id(next_id: u64) -> Self {
        Self {
            entries: VecDeque::with_capacity(SPILL_LEDGER_CAPACITY),
            next_id: Some(next_id),
            max_issued: next_id.saturating_sub(1),
        }
    }

    fn register(&mut self, path: PathBuf) -> Option<u64> {
        let id = self.next_id?;
        self.next_id = id.checked_add(1);
        if id > self.max_issued {
            self.max_issued = id;
        }
        let canon_path = canonicalize_clean(&path).unwrap_or_else(|_| path.clone());
        if self.entries.len() >= SPILL_LEDGER_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back(SpillEntry {
            id,
            path,
            canon_path,
        });
        Some(id)
    }

    fn lookup(&self, id: u64) -> SpillLookup {
        if id == 0 || id > self.max_issued {
            return SpillLookup::Unknown(id);
        }
        if let Some(entry) = self.entries.iter().find(|e| e.id == id) {
            if entry.canon_path.is_file() {
                return SpillLookup::Found(entry.canon_path.clone());
            }
            if entry.path.is_file() {
                return SpillLookup::Found(entry.path.clone());
            }
            return SpillLookup::Expired(id);
        }
        SpillLookup::Expired(id)
    }

    fn contains_canon_path(&self, canon: &Path) -> bool {
        self.entries.iter().any(|entry| {
            paths_equal_ci(&entry.canon_path, canon) && entry.canon_path.is_file()
        })
    }
}

fn global_ledger() -> &'static Mutex<SpillLedger> {
    static LEDGER: OnceLock<Mutex<SpillLedger>> = OnceLock::new();
    LEDGER.get_or_init(|| Mutex::new(SpillLedger::new()))
}

pub fn register_spill(path: PathBuf) -> Option<u64> {
    let mut guard = global_ledger().lock().unwrap_or_else(|e| e.into_inner());
    guard.register(path)
}

/// Classifies any `@<digits>` handle token before validating range/leading-zero rules.
/// Returns `None` for non-numeric `@` paths such as `@types/node`, `@scope`, or `@1:1-10`.
/// Returns `Some(Invalid)` for malformed numeric handles such as `@0`, `@01`, or overflowing IDs.
pub fn classify_spill_token(raw: &str) -> Option<ParsedSpillToken> {
    let rest = raw.strip_prefix('@')?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if rest.starts_with('0') {
        return Some(ParsedSpillToken::Invalid(raw.to_string()));
    }
    match rest.parse::<u64>() {
        Ok(id) if id > 0 => Some(ParsedSpillToken::Valid(id)),
        _ => Some(ParsedSpillToken::Invalid(raw.to_string())),
    }
}

/// Parses a strict spill handle token (`@1`, `@7`, `@42`).
/// Rejects `@0`, leading zeros, scoped names like `@types/node`, and paths with separators.
#[cfg(test)]
pub fn parse_spill_handle(raw: &str) -> Option<u64> {
    match classify_spill_token(raw) {
        Some(ParsedSpillToken::Valid(id)) => Some(id),
        _ => None,
    }
}

pub fn resolve_spill_handle(id: u64) -> SpillLookup {
    let guard = global_ledger().lock().unwrap_or_else(|e| e.into_inner());
    guard.lookup(id)
}

pub fn is_registered_spill_path(canon: &Path) -> bool {
    let guard = global_ledger().lock().unwrap_or_else(|e| e.into_inner());
    guard.contains_canon_path(canon)
}

pub fn format_spill_footer(
    id: u64,
    bytes: usize,
    lines: usize,
    next_start: usize,
    path: &str,
) -> String {
    let total_lines = lines.max(1);
    let start = next_start.clamp(1, total_lines);
    let end = start.saturating_add(199).min(total_lines);
    format!(
        "[spilled {bytes}B, {lines} lines → @{id} · next: slice @{id}:{start}-{end} · grep: rg -n PAT @{id} · file: {path}]"
    )
}

pub fn format_batch_spill_footer(
    total_budget: usize,
    raw_bytes: usize,
    lines: usize,
    id: u64,
    path: &str,
) -> String {
    let total_lines = lines.max(1);
    let end = 200usize.min(total_lines);
    format!(
        "[batch output capped at {total_budget}B from {raw_bytes}B, {lines} lines → @{id} · next: slice @{id}:1-{end} · grep: rg -n PAT @{id} · file: {path}]"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_spill_handle_strict_syntax() {
        assert_eq!(parse_spill_handle("@1"), Some(1));
        assert_eq!(parse_spill_handle("@42"), Some(42));
        assert_eq!(parse_spill_handle("@0"), None);
        assert_eq!(parse_spill_handle("@01"), None);
        assert_eq!(parse_spill_handle("@types/node"), None);
        assert_eq!(parse_spill_handle("@scope"), None);
        assert_eq!(parse_spill_handle("@1:1-10"), None);
        assert_eq!(parse_spill_handle("1"), None);
        assert_eq!(parse_spill_handle(""), None);

        assert_eq!(
            classify_spill_token("@0"),
            Some(ParsedSpillToken::Invalid("@0".to_string()))
        );
        assert_eq!(
            classify_spill_token("@01"),
            Some(ParsedSpillToken::Invalid("@01".to_string()))
        );
        assert_eq!(
            classify_spill_token("@99999999999999999999999999999"),
            Some(ParsedSpillToken::Invalid(
                "@99999999999999999999999999999".to_string()
            ))
        );
        assert_eq!(classify_spill_token("@types/node"), None);
    }

    #[test]
    fn checked_allocation_exhausts_cleanly_at_u64_max() {
        let mut ledger = SpillLedger::with_next_id(u64::MAX - 1);
        let dir = std::env::temp_dir().join(format!(
            "fastsh_ledger_exhaust_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p1 = dir.join("a.txt");
        let p2 = dir.join("b.txt");
        let p3 = dir.join("c.txt");
        std::fs::write(&p1, "one\n").unwrap();
        std::fs::write(&p2, "two\n").unwrap();
        std::fs::write(&p3, "three\n").unwrap();

        let id1 = ledger.register(p1.clone());
        let id2 = ledger.register(p2.clone());
        let id3 = ledger.register(p3);
        assert_eq!(id1, Some(u64::MAX - 1));
        assert_eq!(id2, Some(u64::MAX));
        assert_eq!(id3, None, "must report exhaustion instead of reissuing u64::MAX");

        match ledger.lookup(u64::MAX - 1) {
            SpillLookup::Found(found) => assert_eq!(
                canonicalize_clean(&found).unwrap(),
                canonicalize_clean(&p1).unwrap()
            ),
            other => panic!("expected p1, got {other:?}"),
        }
        match ledger.lookup(u64::MAX) {
            SpillLookup::Found(found) => assert_eq!(
                canonicalize_clean(&found).unwrap(),
                canonicalize_clean(&p2).unwrap()
            ),
            other => panic!("expected p2, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fifo_eviction_and_expiry_behaviour() {
        let mut ledger = SpillLedger::new();
        let dir = std::env::temp_dir().join(format!("fastsh_ledger_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut first_id = 0;
        let mut last_id = 0;
        for i in 0..(SPILL_LEDGER_CAPACITY + 5) {
            let p = dir.join(format!("s{i}.txt"));
            std::fs::write(&p, "hello\nworld\n").unwrap();
            let id = ledger.register(p).expect("handle available");
            if i == 0 {
                first_id = id;
            }
            last_id = id;
        }
        assert_eq!(ledger.lookup(first_id), SpillLookup::Expired(first_id));
        assert!(matches!(ledger.lookup(last_id), SpillLookup::Found(_)));
        assert_eq!(ledger.lookup(last_id + 100), SpillLookup::Unknown(last_id + 100));

        // Deleting the backing file expires an otherwise live entry.
        if let SpillLookup::Found(p) = ledger.lookup(last_id) {
            let _ = std::fs::remove_file(&p);
        }
        assert_eq!(ledger.lookup(last_id), SpillLookup::Expired(last_id));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
