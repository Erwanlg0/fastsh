use std::path::Path;

use crate::builtins_code;

const MAX_SYMBOL_LINES: usize = 200;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SliceSelectors<'a> {
    Ranges(Vec<(usize, usize)>),
    Symbols(Vec<&'a str>),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SliceTarget<'a> {
    pub file: &'a str,
    pub selectors: SliceSelectors<'a>,
}

/// Parses `file:start-end[,start2-end2,...]`, `file:line`, or `file#symbol[,sym2,...]`.
/// Preserves Windows drive prefixes like `C:/foo/bar.rs:10-20,50-60` and `C:/foo/bar.rs#fn_name`.
pub(crate) fn parse_slice_target(spec: &str, default_ctx: usize) -> Option<SliceTarget<'_>> {
    if let Some((file_part, sym_part)) = split_symbol_spec(spec) {
        let symbols: Vec<&str> = sym_part
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if symbols.is_empty() {
            return None;
        }
        return Some(SliceTarget {
            file: file_part,
            selectors: SliceSelectors::Symbols(symbols),
        });
    }

    let colon = spec.rfind(':')?;
    let path_part = &spec[..colon];
    let range_part = &spec[colon + 1..];
    if path_part.is_empty() || range_part.is_empty() {
        return None;
    }

    let mut ranges = Vec::new();
    for seg in range_part.split(',') {
        let seg = seg.trim();
        if seg.is_empty() {
            return None;
        }
        ranges.push(parse_single_range(seg, default_ctx)?);
    }
    if ranges.is_empty() {
        return None;
    }
    Some(SliceTarget {
        file: path_part,
        selectors: SliceSelectors::Ranges(ranges),
    })
}

fn split_symbol_spec(spec: &str) -> Option<(&str, &str)> {
    let hash = spec.rfind('#')?;
    // Ensure `#` is in the filename suffix, not part of a parent directory name.
    let last_sep = spec.rfind(['/', '\\']);
    if last_sep.is_some_and(|sep| hash < sep) {
        return None;
    }
    let file_part = &spec[..hash];
    let sym_part = &spec[hash + 1..];
    if file_part.is_empty() || sym_part.is_empty() {
        return None;
    }
    Some((file_part, sym_part))
}

fn parse_single_range(seg: &str, default_ctx: usize) -> Option<(usize, usize)> {
    if let Some((a, b)) = seg.split_once('-') {
        let s = a.trim().parse::<usize>().ok()?.max(1);
        let e = if b.trim().is_empty() {
            s.saturating_add(50)
        } else {
            b.trim().parse::<usize>().ok()?.max(s)
        };
        Some((s, e))
    } else {
        let center = seg.parse::<usize>().ok()?.max(1);
        Some((
            center.saturating_sub(default_ctx).max(1),
            center.saturating_add(default_ctx),
        ))
    }
}

/// Resolves a symbol name in `lines` to 1-based inclusive `(start, end)` line ranges.
pub(crate) fn resolve_symbol_ranges(
    lines: &[&str],
    file_path: &str,
    symbol: &str,
) -> Vec<(usize, usize)> {
    if lines.is_empty() || symbol.is_empty() {
        return Vec::new();
    }
    let ext = Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let use_outline = builtins_code::has_outline_rules(&ext);

    let mut matches = Vec::new();
    for (idx, &raw) in lines.iter().enumerate() {
        let line = raw.trim_end_matches('\r');
        let matched = if use_outline && builtins_code::is_outline_line(&ext, line) {
            line_declares_symbol(line, symbol, &ext)
        } else if is_brace_language(&ext) {
            looks_like_member_method_decl(line, symbol)
        } else if !use_outline {
            line_declares_symbol(line, symbol, &ext)
        } else {
            false
        };
        if !matched {
            continue;
        }
        let start_1 = idx + 1;
        let end_1 = find_symbol_end_line(lines, idx, &ext);
        matches.push((start_1, end_1));
    }
    matches
}

fn looks_like_member_method_decl(line: &str, symbol: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("return ")
        || trimmed.starts_with("throw ")
        || trimmed.starts_with("if ")
        || trimmed.starts_with("if(")
        || trimmed.starts_with("for ")
        || trimmed.starts_with("for(")
        || trimmed.starts_with("while ")
        || trimmed.starts_with("while(")
        || trimmed.starts_with("switch ")
        || trimmed.starts_with("catch ")
        || trimmed.starts_with("else ")
        || trimmed.starts_with("new ")
    {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut offset = 0;
    while let Some(pos) = trimmed[offset..].find(symbol) {
        let start = offset + pos;
        let end = start + symbol.len();
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            let before = trimmed[..start].trim_end();
            let after = trimmed[end..].trim_start();
            let is_call_receiver =
                before.ends_with('.') || before.ends_with("::") || before.ends_with("->");
            let has_assignment_before = before.contains('=');
            let followed_by_params = after.starts_with('(');
            let has_header_shape =
                trimmed.ends_with('{') || trimmed.ends_with(')') || trimmed.contains(") throws ");
            if !is_call_receiver && !has_assignment_before && followed_by_params && has_header_shape
            {
                return true;
            }
        }
        offset = start + 1;
    }
    false
}

fn line_declares_symbol(line: &str, symbol: &str, ext: &str) -> bool {
    if ext == "md" || ext == "markdown" {
        let heading = line.trim_start().trim_start_matches('#').trim();
        return heading.eq_ignore_ascii_case(symbol)
            || heading.to_ascii_lowercase().contains(&symbol.to_ascii_lowercase());
    }
    contains_whole_ident(line, symbol)
}

fn contains_whole_ident(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(needle) {
        let start = offset + pos;
        let end = start + needle.len();
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_symbol_end_line(lines: &[&str], start_idx: usize, ext: &str) -> usize {
    let max_idx = (start_idx + MAX_SYMBOL_LINES - 1).min(lines.len().saturating_sub(1));
    if matches!(ext, "md" | "markdown") {
        return find_markdown_end(lines, start_idx, max_idx);
    }
    if matches!(ext, "py" | "yaml" | "yml") {
        return find_indent_end(lines, start_idx, max_idx);
    }
    if is_brace_language(ext) {
        return find_brace_end(lines, start_idx, max_idx);
    }
    (start_idx + 30).min(max_idx) + 1
}

fn is_brace_language(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "java" | "kt" | "kts" | "cs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs"
            | "go" | "c" | "h" | "cc" | "cpp" | "hpp" | "cxx"
    )
}

fn find_brace_end(lines: &[&str], start_idx: usize, max_idx: usize) -> usize {
    let mut depth = 0i32;
    let mut saw_open = false;
    for (idx, &raw) in lines.iter().enumerate().take(max_idx + 1).skip(start_idx) {
        let (opens, closes, ends_semi) = scan_line_braces(raw);
        if opens > 0 {
            saw_open = true;
        }
        depth += opens - closes;
        if saw_open && depth <= 0 {
            return idx + 1;
        }
        if !saw_open && ends_semi {
            return idx + 1;
        }
    }
    max_idx + 1
}

fn scan_line_braces(line: &str) -> (i32, i32, bool) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut opens = 0i32;
    let mut closes = 0i32;
    let mut in_str: Option<u8> = None;
    let mut last_code_byte = 0u8;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
            i += 1;
            continue;
        }
        if b == b'{' {
            opens += 1;
        } else if b == b'}' {
            closes += 1;
        }
        if !b.is_ascii_whitespace() {
            last_code_byte = b;
        }
        i += 1;
    }
    (opens, closes, last_code_byte == b';')
}

fn find_indent_end(lines: &[&str], start_idx: usize, max_idx: usize) -> usize {
    let base_indent = leading_spaces(lines[start_idx]);
    let mut last_non_empty = start_idx;
    for (idx, &raw) in lines.iter().enumerate().take(max_idx + 1).skip(start_idx + 1) {
        if raw.trim().is_empty() {
            continue;
        }
        if leading_spaces(raw) <= base_indent {
            return last_non_empty + 1;
        }
        last_non_empty = idx;
    }
    last_non_empty + 1
}

fn leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn find_markdown_end(lines: &[&str], start_idx: usize, max_idx: usize) -> usize {
    let base_level = lines[start_idx]
        .trim_start()
        .bytes()
        .take_while(|&b| b == b'#')
        .count();
    for (idx, &raw) in lines.iter().enumerate().take(max_idx + 1).skip(start_idx + 1) {
        let trimmed = raw.trim_start();
        if trimmed.starts_with('#') {
            let level = trimmed.bytes().take_while(|&b| b == b'#').count();
            if level > 0 && level <= base_level {
                return idx;
            }
        }
    }
    max_idx + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_range_and_symbol_specs_including_windows_paths() {
        assert_eq!(
            parse_slice_target("C:/repo/Foo.java:10-20,50-60,80", 5),
            Some(SliceTarget {
                file: "C:/repo/Foo.java",
                selectors: SliceSelectors::Ranges(vec![(10, 20), (50, 60), (75, 85)]),
            })
        );
        assert_eq!(
            parse_slice_target("C:/repo/Foo.java#saveConvoi,deleteConvoi", 10),
            Some(SliceTarget {
                file: "C:/repo/Foo.java",
                selectors: SliceSelectors::Symbols(vec!["saveConvoi", "deleteConvoi"]),
            })
        );
        assert_eq!(parse_slice_target("no_range.rs", 10), None);
    }

    #[test]
    fn resolves_java_and_rust_method_blocks() {
        let java = vec![
            "public class Demo {",
            "    public void first() {",
            "        System.out.println(\"}\");",
            "    }",
            "    public int second(int x) {",
            "        if (x > 0) {",
            "            return x;",
            "        }",
            "        return 0;",
            "    }",
            "}",
        ];
        assert_eq!(resolve_symbol_ranges(&java, "Demo.java", "first"), vec![(2, 4)]);
        assert_eq!(resolve_symbol_ranges(&java, "Demo.java", "second"), vec![(5, 10)]);
        assert!(resolve_symbol_ranges(&java, "Demo.java", "missing").is_empty());
    }

    #[test]
    fn resolves_python_indent_block() {
        let py = vec![
            "def alpha():",
            "    x = 1",
            "    return x",
            "",
            "def beta():",
            "    return 2",
        ];
        assert_eq!(resolve_symbol_ranges(&py, "app.py", "alpha"), vec![(1, 3)]);
        assert_eq!(resolve_symbol_ranges(&py, "app.py", "beta"), vec![(5, 6)]);
    }
}
