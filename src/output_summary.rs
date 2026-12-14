use std::path::Path;

use crate::builtins_code;

const MAX_OUTLINE_ITEMS: usize = 12;
const MAX_DIFF_FILES: usize = 6;
const MAX_ITEM_CHARS: usize = 72;

/// Summarizes code declarations found in omitted trailing lines of a `cat`/`slice` spill.
/// Returns `None` when the file extension has no outline rules or no declarations are found.
pub(crate) fn summarize_omitted_code_outline(
    omitted_lines: &[&str],
    file_path: &str,
    first_omitted_line: usize,
    max_bytes: usize,
) -> Option<String> {
    if omitted_lines.is_empty() || max_bytes < 64 {
        return None;
    }
    let ext = Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    if !builtins_code::has_outline_rules(&ext) {
        return None;
    }

    let mut items: Vec<String> = Vec::new();
    let mut total_found = 0usize;
    for (idx, &raw) in omitted_lines.iter().enumerate() {
        if !builtins_code::is_outline_line(&ext, raw) {
            continue;
        }
        total_found += 1;
        if items.len() < MAX_OUTLINE_ITEMS {
            let line_no = first_omitted_line + idx;
            let trimmed = truncate_chars(raw.trim(), MAX_ITEM_CHARS);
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
        // Leave room for a closing ` (+N more)]` suffix.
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
    Some(out)
}

#[derive(Default)]
struct DiffFileStat<'a> {
    path: &'a str,
    adds: usize,
    dels: usize,
}

/// Summarizes omitted unified diff lines (both multi-file `git diff` and single-file `diff -u`).
pub(crate) fn summarize_omitted_diff(omitted_lines: &[&str], max_bytes: usize) -> Option<String> {
    if omitted_lines.is_empty() || max_bytes < 48 {
        return None;
    }
    let mut files: Vec<DiffFileStat<'_>> = Vec::new();
    let mut orphan_adds = 0usize;
    let mut orphan_dels = 0usize;
    let mut hunks = 0usize;

    for &line in omitted_lines {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let f = rest
                .split_whitespace()
                .nth(1)
                .unwrap_or(rest)
                .trim_start_matches("b/");
            push_or_select_file(&mut files, f);
        } else if let Some(f) = line.strip_prefix("+++ b/") {
            push_or_select_file(&mut files, f);
        } else if line.starts_with("@@ ") {
            hunks += 1;
        } else if line.starts_with('+') && !line.starts_with("+++") {
            if let Some(cur) = files.last_mut() {
                cur.adds += 1;
            } else {
                orphan_adds += 1;
            }
        } else if line.starts_with('-') && !line.starts_with("---") {
            if let Some(cur) = files.last_mut() {
                cur.dels += 1;
            } else {
                orphan_dels += 1;
            }
        }
    }

    if files.is_empty() {
        if orphan_adds == 0 && orphan_dels == 0 && hunks == 0 {
            return None;
        }
        return Some(format!(
            "[omitted diff summary: +{orphan_adds}/-{orphan_dels} lines across {hunks} hunk(s)]"
        ));
    }

    let mut out = format!("[omitted diff summary: {} file(s) — ", files.len());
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
    Some(out)
}

fn push_or_select_file<'a>(files: &mut Vec<DiffFileStat<'a>>, path: &'a str) {
    if files.last().is_some_and(|f| f.path == path) {
        return;
    }
    files.push(DiffFileStat {
        path,
        adds: 0,
        dels: 0,
    });
}

fn truncate_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_omitted_rust_and_java_outline() {
        let lines = vec![
            "    let x = 1;",
            "pub fn alpha(a: i32) -> i32 {",
            "    a + 1",
            "}",
            "pub struct Beta {",
            "    field: String,",
            "}",
        ];
        let summary = summarize_omitted_code_outline(&lines, "src/demo.rs", 50, 400).unwrap();
        assert!(summary.contains("omitted outline (2 symbols)"), "{summary}");
        assert!(summary.contains("L51: pub fn alpha"), "{summary}");
        assert!(summary.contains("L54: pub struct Beta"), "{summary}");
    }

    #[test]
    fn summarizes_omitted_multi_file_and_single_file_diff() {
        let multi = vec![
            "diff --git a/src/a.rs b/src/a.rs",
            "+++ b/src/a.rs",
            "@@ -1,2 +1,3 @@",
            "+added1",
            "+added2",
            "-removed1",
            "diff --git a/src/b.rs b/src/b.rs",
            "+only_add",
        ];
        let s = summarize_omitted_diff(&multi, 400).unwrap();
        assert!(s.contains("2 file(s)"), "{s}");
        assert!(s.contains("src/a.rs (+2/-1)"), "{s}");
        assert!(s.contains("src/b.rs (+1/-0)"), "{s}");

        let single = vec!["@@ -10,3 +10,4 @@", "+new_line", "-old_line"];
        let s2 = summarize_omitted_diff(&single, 200).unwrap();
        assert!(s2.contains("+1/-1 lines across 1 hunk(s)"), "{s2}");
    }
}
