use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde_json::{json, Value};

use crate::builtins_code;

pub(crate) const SOFT_READ_DEFAULT_MAX_LINES: usize = 150;
const SOFT_READ_MAX_PROBE_BYTES: usize = 64 * 1024;

/// Evaluates Antigravity `PreToolUse` `read_file` arguments in `--soft-read` mode (Option A).
/// When `read_file` is called without `StartLine`/`EndLine` on a recognized code file exceeding
/// `max_lines`, returns `{"decision":"allow","overwrite":{"StartLine":1,"EndLine":<max_lines>}}`.
/// Returns `None` (caller falls back to plain `allow`) for bounded reads, small files, non-code
/// assets, or any I/O error.
pub(crate) fn evaluate_antigravity_soft_read(args: &Value, max_lines: usize) -> Option<String> {
    if max_lines == 0 {
        return None;
    }
    let has_start = args
        .get("StartLine")
        .or_else(|| args.get("startLine"))
        .is_some_and(|v| !v.is_null());
    let has_end = args
        .get("EndLine")
        .or_else(|| args.get("endLine"))
        .is_some_and(|v| !v.is_null());
    if has_start || has_end {
        return None;
    }

    let path_str = args
        .get("Path")
        .or_else(|| args.get("path"))
        .or_else(|| args.get("AbsolutePath"))
        .and_then(Value::as_str)?;
    let path = Path::new(path_str);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    if !builtins_code::has_outline_rules(&ext) {
        return None;
    }

    if !file_exceeds_lines(path, max_lines) {
        return None;
    }

    serde_json::to_string(&json!({
        "decision": "allow",
        "overwrite": {
            "StartLine": 1,
            "EndLine": max_lines
        }
    }))
    .ok()
}

fn file_exceeds_lines(path: &Path, max_lines: usize) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 8192];
    let mut total_read = 0usize;
    let mut newlines = 0usize;
    let mut saw_any_byte = false;
    let mut last_was_newline = false;

    while total_read < SOFT_READ_MAX_PROBE_BYTES {
        let to_read = buf.len().min(SOFT_READ_MAX_PROBE_BYTES - total_read);
        let Ok(n) = file.read(&mut buf[..to_read]) else {
            return false;
        };
        if n == 0 {
            break;
        }
        saw_any_byte = true;
        total_read += n;
        let chunk = &buf[..n];
        // Skip binary files quickly if a NUL byte appears in the probed prefix.
        if chunk.contains(&0) {
            return false;
        }
        newlines += chunk.iter().filter(|&&b| b == b'\n').count();
        last_was_newline = chunk[n - 1] == b'\n';
        if newlines > max_lines {
            return true;
        }
    }

    let line_count = if !saw_any_byte {
        0
    } else if last_was_newline {
        newlines
    } else {
        newlines + 1
    };
    line_count > max_lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_unbounded_read_file_on_large_code_file_and_allows_bounded_or_small() {
        let dir = std::env::temp_dir().join(format!("fastsh-soft-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let big_rs = dir.join("big.rs");
        let big_content = (1..=200)
            .map(|i| format!("fn f_{i}() {{}}\n"))
            .collect::<String>();
        std::fs::write(&big_rs, big_content).unwrap();

        let small_rs = dir.join("small.rs");
        std::fs::write(&small_rs, "fn tiny() {}\n").unwrap();

        let big_png = dir.join("img.png");
        std::fs::write(&big_png, vec![b'\n'; 300]).unwrap();

        // Unbounded large code file -> allow + overwrite 1..150
        let out = evaluate_antigravity_soft_read(
            &json!({"Path": big_rs.to_string_lossy()}),
            SOFT_READ_DEFAULT_MAX_LINES,
        )
        .expect("expected overwrite JSON");
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["decision"], "allow");
        assert_eq!(parsed["overwrite"]["StartLine"], 1);
        assert_eq!(parsed["overwrite"]["EndLine"], 150);

        // Already bounded -> None (plain allow)
        assert!(evaluate_antigravity_soft_read(
            &json!({"Path": big_rs.to_string_lossy(), "StartLine": 1, "EndLine": 80}),
            SOFT_READ_DEFAULT_MAX_LINES,
        )
        .is_none());

        // Small code file -> None
        assert!(evaluate_antigravity_soft_read(
            &json!({"Path": small_rs.to_string_lossy()}),
            SOFT_READ_DEFAULT_MAX_LINES,
        )
        .is_none());

        // Non-code file -> None
        assert!(evaluate_antigravity_soft_read(
            &json!({"Path": big_png.to_string_lossy()}),
            SOFT_READ_DEFAULT_MAX_LINES,
        )
        .is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
