use std::collections::HashSet;
use std::path::{Path, PathBuf};

use deno_task_shell::parser::{
    self, CommandInner, IoFile, PipelineInner, Sequence, SequentialList, WordPart,
};

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};

use super::exec::{is_builtin_name, is_control_flow_builtin};
use super::fence::{
    canonicalize_clean, check_path_within_root_access, normalize_lexical_components,
    normalize_windows_path, resolve_arg_path, PathAccess,
};
use super::fs_ops::{parse_slice_line_count, SliceCount};

pub(super) type FetchPipeSpec = (Vec<String>, bool, Option<usize>);
pub(super) const DYN_EXEC_INTERNAL: &str = "__fastsh_dyn_exec";
pub(super) const ARITH_EXEC_INTERNAL: &str = "__fastsh_arith";
pub(super) const PARAM_EXEC_INTERNAL: &str = "__fastsh_param";
pub(super) const WORD_EXEC_INTERNAL: &str = "__fastsh_word_exec";
pub(super) const WORD_SETVAR_INTERNAL: &str = "__fastsh_setvar";

const HEAD_PIPE_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("quiet", Some('q'), Some("quiet")).with_aliases(&["silent"]),
    FlagSpec::flag("verbose", Some('v'), Some("verbose")),
    FlagSpec::str("lines", Some('n'), Some("lines")),
    FlagSpec::str("bytes", Some('c'), Some("bytes")),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum SedNextArg {
    None,
    Script,
    File,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AwkNextArg {
    None,
    OtherArg,
    File,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GrepNextArg {
    None,
    Pattern,
    OtherArg,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CmdRole {
    ExpectCmd { env_wrapper: bool },
    Sed { need_script: bool, next_arg: SedNextArg, end_of_opts: bool, after_bare_i: bool },
    Awk { need_prog: bool, next_arg: AwkNextArg, end_of_opts: bool },
    Grep { need_pat: bool, next_arg: GrepNextArg, end_of_opts: bool },
    Other,
}

#[derive(Clone, Copy)]
struct LexState {
    role: CmdRole,
    expect_redirect_target: bool,
}

impl Default for LexState {
    fn default() -> Self {
        Self {
            role: CmdRole::ExpectCmd { env_wrapper: false },
            expect_redirect_target: false,
        }
    }
}

fn is_shell_op_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'|' | b'&' | b';' | b'>' | b'<' | b'(' | b')')
}

fn is_unc_server_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
}

fn match_unc_start(bytes: &[u8], pos: usize, in_dq: bool) -> bool {
    if pos + 4 >= bytes.len() || bytes[pos] != b'\\' || bytes[pos + 1] != b'\\' {
        return false;
    }
    let first = bytes[pos + 2];
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    let mut k = pos + 2;
    while k < bytes.len() && is_unc_server_char(bytes[k]) {
        k += 1;
    }
    if k == pos + 2 || k >= bytes.len() || bytes[k] != b'\\' {
        return false;
    }
    // Skip `\` (or `\\` inside double quotes) between server and share
    let after_sep = if in_dq && bytes.get(k + 1) == Some(&b'\\') {
        k + 2
    } else {
        k + 1
    };
    let Some(&share_ch) = bytes.get(after_sep) else {
        return false;
    };
    !matches!(
        share_ch,
        b'\\' | b'/' | b'"' | b'\'' | b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&' | b'>' | b'<' | b'(' | b')'
    )
}

fn is_valid_var_assign_prefix(raw: &str) -> bool {
    let Some((name, _)) = raw.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn unquote_simple_word(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars();
    let mut in_sq = false;
    let mut in_dq = false;
    while let Some(c) = chars.next() {
        if c == '\'' && !in_dq {
            in_sq = !in_sq;
        } else if c == '"' && !in_sq {
            in_dq = !in_dq;
        } else if c == '\\' && !in_sq {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn should_suppress_msys_path(state: &LexState, word_preview: Option<&str>) -> bool {
    if state.expect_redirect_target {
        return false;
    }
    let is_opt = word_preview.is_some_and(|w| w.starts_with('-') && w != "-" && w != "--");
    match state.role {
        CmdRole::Sed { need_script, next_arg, end_of_opts, .. } => {
            if next_arg == SedNextArg::Script {
                true
            } else if next_arg == SedNextArg::File {
                false
            } else {
                need_script && (end_of_opts || !is_opt)
            }
        }
        CmdRole::Awk { need_prog, next_arg, end_of_opts } => {
            if next_arg != AwkNextArg::None {
                false
            } else {
                need_prog && (end_of_opts || !is_opt)
            }
        }
        CmdRole::Grep { need_pat, next_arg, end_of_opts } => {
            if next_arg == GrepNextArg::Pattern {
                true
            } else if next_arg == GrepNextArg::OtherArg {
                false
            } else {
                need_pat && (end_of_opts || !is_opt)
            }
        }
        _ => false,
    }
}

fn advance_lex_state(state: &mut LexState, raw_word: &str) {
    if state.expect_redirect_target {
        state.expect_redirect_target = false;
        return;
    }
    let word = unquote_simple_word(raw_word);
    let was_unquoted_assign = !raw_word.starts_with('\'')
        && !raw_word.starts_with('"')
        && is_valid_var_assign_prefix(&word);

    match &mut state.role {
        CmdRole::ExpectCmd { env_wrapper } => {
            if was_unquoted_assign {
                return;
            }
            if *env_wrapper && (word == "-i" || word == "--ignore-environment" || word == "-") {
                return;
            }
            let base = word
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(&word)
                .strip_suffix(".exe")
                .unwrap_or(word.rsplit(['/', '\\']).next().unwrap_or(&word))
                .to_ascii_lowercase();
            if base == "env" {
                *env_wrapper = true;
                return;
            }
            state.role = match base.as_str() {
                "sed" => CmdRole::Sed {
                    need_script: true,
                    next_arg: SedNextArg::None,
                    end_of_opts: false,
                    after_bare_i: false,
                },
                "awk" => CmdRole::Awk {
                    need_prog: true,
                    next_arg: AwkNextArg::None,
                    end_of_opts: false,
                },
                "rg" | "grep" => CmdRole::Grep {
                    need_pat: true,
                    next_arg: GrepNextArg::None,
                    end_of_opts: false,
                },
                _ => CmdRole::Other,
            };
        }
        CmdRole::Sed {
            need_script,
            next_arg,
            end_of_opts,
            after_bare_i,
        } => {
            if *next_arg == SedNextArg::Script {
                *next_arg = SedNextArg::None;
                *need_script = false;
                *after_bare_i = false;
                return;
            }
            if *next_arg == SedNextArg::File {
                *next_arg = SedNextArg::None;
                *need_script = false;
                *after_bare_i = false;
                return;
            }
            if !*end_of_opts && word == "--" {
                *end_of_opts = true;
                *after_bare_i = false;
                return;
            }
            if !*end_of_opts && word.starts_with("--") {
                *after_bare_i = false;
                if word == "--expression" {
                    *next_arg = SedNextArg::Script;
                    *need_script = false;
                } else if word.starts_with("--expression=") {
                    *need_script = false;
                } else if word == "--file" {
                    *next_arg = SedNextArg::File;
                    *need_script = false;
                } else if word.starts_with("--file=") {
                    *need_script = false;
                } else if word == "--in-place" {
                    *after_bare_i = true;
                }
                return;
            }
            if !*end_of_opts && word.starts_with('-') && word.len() > 1 {
                *after_bare_i = false;
                let rest = &word[1..];
                for (idx, ch) in rest.char_indices() {
                    if ch == 'e' {
                        if idx + 1 == rest.len() {
                            *next_arg = SedNextArg::Script;
                        }
                        *need_script = false;
                        break;
                    } else if ch == 'f' {
                        if idx + 1 == rest.len() {
                            *next_arg = SedNextArg::File;
                        }
                        *need_script = false;
                        break;
                    } else if ch == 'i' {
                        if idx + 1 == rest.len() {
                            *after_bare_i = true;
                        }
                        break;
                    }
                }
                return;
            }
            if *after_bare_i {
                *after_bare_i = false;
                if word.is_empty() || word.starts_with('.') {
                    return;
                }
            }
            *need_script = false;
        }
        CmdRole::Awk {
            need_prog,
            next_arg,
            end_of_opts,
        } => {
            if *next_arg != AwkNextArg::None {
                if *next_arg == AwkNextArg::File {
                    *need_prog = false;
                }
                *next_arg = AwkNextArg::None;
                return;
            }
            if !*end_of_opts && word == "--" {
                *end_of_opts = true;
                return;
            }
            if !*end_of_opts && word.starts_with("--") {
                if word == "--file" {
                    *next_arg = AwkNextArg::File;
                    *need_prog = false;
                } else if word.starts_with("--file=") {
                    *need_prog = false;
                } else if matches!(word.as_str(), "--field-separator" | "--assign") {
                    *next_arg = AwkNextArg::OtherArg;
                }
                return;
            }
            if !*end_of_opts && word.starts_with('-') && word.len() > 1 {
                let rest = &word[1..];
                for (idx, ch) in rest.char_indices() {
                    if ch == 'f' {
                        if idx + 1 == rest.len() {
                            *next_arg = AwkNextArg::File;
                        }
                        *need_prog = false;
                        break;
                    } else if matches!(ch, 'F' | 'v') {
                        if idx + 1 == rest.len() {
                            *next_arg = AwkNextArg::OtherArg;
                        }
                        break;
                    }
                }
                return;
            }
            *need_prog = false;
        }
        CmdRole::Grep {
            need_pat,
            next_arg,
            end_of_opts,
        } => {
            if *next_arg == GrepNextArg::Pattern {
                *next_arg = GrepNextArg::None;
                *need_pat = false;
                return;
            }
            if *next_arg == GrepNextArg::OtherArg {
                *next_arg = GrepNextArg::None;
                return;
            }
            if !*end_of_opts && word == "--" {
                *end_of_opts = true;
                return;
            }
            if !*end_of_opts && word.starts_with("--") {
                if word == "--regexp" {
                    *next_arg = GrepNextArg::Pattern;
                    *need_pat = false;
                } else if word.starts_with("--regexp=") || word == "--files" || word.starts_with("--file=") {
                    *need_pat = false;
                } else if word == "--file" {
                    *next_arg = GrepNextArg::OtherArg;
                    *need_pat = false;
                } else if matches!(
                    word.as_str(),
                    "--glob" | "--type" | "--type-not" | "--encoding" | "--enc" | "--after-context"
                        | "--before-context" | "--context" | "--max-count" | "--max-depth"
                ) {
                    *next_arg = GrepNextArg::OtherArg;
                }
                return;
            }
            if !*end_of_opts && word.starts_with('-') && word.len() > 1 {
                let rest = &word[1..];
                for (idx, ch) in rest.char_indices() {
                    if ch == 'e' {
                        if idx + 1 == rest.len() {
                            *next_arg = GrepNextArg::Pattern;
                        }
                        *need_pat = false;
                        break;
                    } else if ch == 'f' {
                        if idx + 1 == rest.len() {
                            *next_arg = GrepNextArg::OtherArg;
                        }
                        *need_pat = false;
                        break;
                    } else if matches!(ch, 'g' | 't' | 'T' | 'E' | 'A' | 'B' | 'C' | 'm' | 'd') {
                        if idx + 1 == rest.len() {
                            *next_arg = GrepNextArg::OtherArg;
                        }
                        break;
                    }
                }
                return;
            }
            *need_pat = false;
        }
        CmdRole::Other => {}
    }
}

fn scan_word_preview(cmd: &str, start: usize) -> &str {
    let bytes = cmd.as_bytes();
    let mut i = start;
    let mut in_sq = false;
    let mut in_dq = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
        } else if in_dq {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else if b == b'"' {
                in_dq = false;
                i += 1;
            } else {
                i += 1;
            }
        } else if b == b'\'' {
            in_sq = true;
            i += 1;
        } else if b == b'"' {
            in_dq = true;
            i += 1;
        } else if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
        } else if is_shell_op_byte(b) {
            break;
        } else {
            i += 1;
        }
    }
    &cmd[start..i]
}

fn rewrite_windows_path_segment(cmd: &str, start: usize, in_dq: bool, out: &mut String) -> usize {
    let bytes = cmd.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        let next = cmd[i..].chars().next().unwrap();
        if in_dq {
            if next == '\\' {
                if bytes.get(i + 1) == Some(&b'\\') {
                    out.push('/');
                    i += 2;
                    continue;
                }
                if bytes.get(i + 1) == Some(&b'"') {
                    break;
                }
                out.push('/');
                i += 1;
                continue;
            }
            if matches!(next, '"' | '\n' | '\r') {
                break;
            }
            out.push(next);
            i += next.len_utf8();
        } else {
            if matches!(
                next,
                ' ' | '\t' | '\n' | '\r' | '|' | '&' | ';' | '>' | '<' | ')' | '(' | '"' | '\''
            ) {
                break;
            }
            if next == '\\' {
                out.push('/');
            } else {
                out.push(next);
            }
            i += next.len_utf8();
        }
    }
    i
}

/// Normalizes `/f/...`, `/dev/null`, `F:\...`, and UNC `\\server\share` tokens inside a POSIX
/// command string in an escape-aware manner before passing it to `deno_task_shell::parser::parse`.
pub fn preprocess_command(cmd: &str) -> String {
    let bytes = cmd.as_bytes();
    let mut out = String::with_capacity(cmd.len() + 8);
    let mut i = 0usize;
    let mut state = LexState::default();
    let mut state_stack: Vec<LexState> = Vec::new();
    let mut word_start: Option<usize> = None;
    let mut suppress_msys = false;

    while i < bytes.len() {
        let b = bytes[i];

        // Outside word / token boundaries: whitespace, comments, shell operators
        if word_start.is_none() {
            if matches!(b, b' ' | b'\t' | b'\r') {
                out.push(b as char);
                i += 1;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
                state = LexState::default();
                i += 1;
                continue;
            }
            if b == b'#' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    let ch = cmd[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            }
            if matches!(b, b';' | b'|' | b'&') {
                out.push(b as char);
                i += 1;
                if i < bytes.len() && matches!((b, bytes[i]), (b'|', b'|') | (b'|', b'&') | (b'&', b'&')) {
                    out.push(bytes[i] as char);
                    i += 1;
                }
                state = LexState::default();
                continue;
            }
            if b == b'(' {
                out.push('(');
                i += 1;
                state_stack.push(state);
                state = LexState::default();
                continue;
            }
            if b == b')' {
                out.push(')');
                i += 1;
                state = state_stack.pop().unwrap_or_default();
                continue;
            }
            if matches!(b, b'>' | b'<') {
                out.push(b as char);
                i += 1;
                if i < bytes.len() && (bytes[i] == b || bytes[i] == b'&') {
                    out.push(bytes[i] as char);
                    i += 1;
                    if b == b'<' && i < bytes.len() && bytes[i] == b'<' {
                        out.push('<');
                        i += 1;
                    }
                }
                state.expect_redirect_target = true;
                continue;
            }

            let preview = scan_word_preview(cmd, i);
            suppress_msys = should_suppress_msys_path(&state, Some(preview));
            word_start = Some(i);
        }

        // Inside a word token: check if a shell operator ends the word
        if is_shell_op_byte(b) {
            if let Some(ws) = word_start.take() {
                advance_lex_state(&mut state, &cmd[ws..i]);
            }
            suppress_msys = false;
            continue;
        }

        // Handle arithmetic expansion `$(( ... ))` verbatim without path rewriting
        if bytes[i..].starts_with(b"$((") {
            if let Some(end) = find_arith_close(cmd, i) {
                out.push_str(&cmd[i..end]);
                i = end;
                continue;
            }
        }

        // Handle command substitution `$( ... )` by tracking nested state
        if bytes[i..].starts_with(b"$(") {
            out.push_str("$(");
            i += 2;
            if let Some(ws) = word_start.take() {
                let _ = ws;
            }
            state_stack.push(state);
            state = LexState::default();
            suppress_msys = false;
            continue;
        }

        // Single-quoted segment `'...'` (copy verbatim)
        if b == b'\'' {
            out.push('\'');
            i += 1;
            while i < bytes.len() {
                let ch = cmd[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\'' {
                    break;
                }
            }
            continue;
        }

        // Double-quoted segment `"..."`
        if b == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() {
                let cur = bytes[i];
                if cur == b'"' {
                    out.push('"');
                    i += 1;
                    break;
                }
                if bytes[i..].starts_with(b"$((") {
                    if let Some(end) = find_arith_close(cmd, i) {
                        out.push_str(&cmd[i..end]);
                        i = end;
                        continue;
                    }
                }
                if bytes[i..].starts_with(b"$(") {
                    if let Some(end) = find_cmd_subst_close(cmd, i + 1) {
                        out.push_str("$(");
                        out.push_str(&preprocess_command(&cmd[i + 2..end - 1]));
                        out.push(')');
                        i = end;
                        continue;
                    }
                }
                let at_dq_boundary = bytes[i - 1] == b'"'
                    || matches!(bytes[i - 1], b' ' | b'\t' | b'=' | b',' | b';');

                if at_dq_boundary && match_unc_start(bytes, i, true) {
                    out.push_str("//");
                    i = rewrite_windows_path_segment(cmd, i + 2, true, &mut out);
                    continue;
                }

                if at_dq_boundary
                    && bytes[i].is_ascii_alphabetic()
                    && i + 2 < bytes.len()
                    && bytes[i + 1] == b':'
                    && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
                {
                    let drive = (bytes[i] as char).to_ascii_uppercase();
                    out.push(drive);
                    out.push(':');
                    out.push('/');
                    i = rewrite_windows_path_segment(cmd, i + 3, true, &mut out);
                    continue;
                }

                if matches!(bytes[i - 1], b'"' | b'=') && !suppress_msys {
                    if bytes[i..].starts_with(b"/dev/null") {
                        let after = bytes.get(i + 9).copied();
                        if matches!(after, None | Some(b'"' | b' ' | b'\t' | b'\n' | b'\r')) {
                            out.push_str("NUL");
                            i += 9;
                            continue;
                        }
                    }
                    if cur == b'/'
                        && i + 2 < bytes.len()
                        && bytes[i + 1].is_ascii_alphabetic()
                        && bytes[i + 2] == b'/'
                    {
                        let drive = (bytes[i + 1] as char).to_ascii_uppercase();
                        out.push(drive);
                        out.push(':');
                        out.push('/');
                        i += 3;
                        continue;
                    }
                }

                if cur == b'\\' && i + 1 < bytes.len() {
                    let next_ch = cmd[i + 1..].chars().next().unwrap();
                    out.push('\\');
                    out.push(next_ch);
                    i += 1 + next_ch.len_utf8();
                    continue;
                }

                let ch = cmd[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }

        // Unquoted token boundary check
        let at_boundary = i == 0
            || matches!(
                bytes[i - 1],
                b' ' | b'\t' | b'\n' | b'\r' | b'=' | b'>' | b'<' | b'(' | b';' | b',' | b'|' | b'&'
            );

        if at_boundary && match_unc_start(bytes, i, false) {
            out.push_str("//");
            i = rewrite_windows_path_segment(cmd, i + 2, false, &mut out);
            continue;
        }

        if at_boundary && !suppress_msys && bytes[i..].starts_with(b"/dev/null") {
            let after = bytes.get(i + 9).copied();
            if after.is_none()
                || matches!(
                    after,
                    Some(b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&' | b')' | b'>' | b'<')
                )
            {
                out.push_str("NUL");
                i += 9;
                continue;
            }
        }

        if at_boundary
            && !suppress_msys
            && b == b'/'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_alphabetic()
            && bytes[i + 2] == b'/'
            && (!is_option_value_equals(bytes, i) || msys_drive_exists(bytes[i + 1]))
        {
            let drive = (bytes[i + 1] as char).to_ascii_uppercase();
            out.push(drive);
            out.push(':');
            out.push('/');
            i += 3;
            continue;
        }

        if at_boundary
            && b.is_ascii_alphabetic()
            && i + 2 < bytes.len()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
        {
            let drive = (b as char).to_ascii_uppercase();
            out.push(drive);
            out.push(':');
            out.push('/');
            i = rewrite_windows_path_segment(cmd, i + 3, false, &mut out);
            continue;
        }

        // Escaped character outside quotes (`\;`, `\"`, `\'`, `\\`, `\ `, etc.)
        if b == b'\\' && i + 1 < bytes.len() {
            let next_ch = cmd[i + 1..].chars().next().unwrap();
            out.push('\\');
            out.push(next_ch);
            i += 1 + next_ch.len_utf8();
            continue;
        }

        let ch = cmd[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if let Some(ws) = word_start {
        advance_lex_state(&mut state, &cmd[ws..]);
    }

    out
}

// ============================================================================
// Shell Pre-Parse Complexity Guard & POSIX `$(( ... ))` Arithmetic Expansion
// ============================================================================

pub(super) const MAX_SHELL_NEST_DEPTH: usize = 24;
pub(super) const MAX_SHELL_BOOL_CHAIN: usize = 64;
pub(super) const MAX_SHELL_PIPE_CHAIN: usize = 64;
const MAX_ARITH_DEPTH: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShellScanScope {
    Top,
    Subshell,
    CmdSubst,
    DoubleQuote,
    Arith,
    Param,
    Brace,
}

impl ShellScanScope {
    fn counts_as_nest(self) -> bool {
        matches!(
            self,
            ShellScanScope::Subshell
                | ShellScanScope::CmdSubst
                | ShellScanScope::Arith
                | ShellScanScope::Param
                | ShellScanScope::Brace
        )
    }
}

struct ShellScanFrame {
    kind: ShellScanScope,
    bool_chain: usize,
    pipe_chain: usize,
    arith_parens: usize,
    in_word: bool,
}

impl ShellScanFrame {
    fn new(kind: ShellScanScope) -> Self {
        Self {
            kind,
            bool_chain: 0,
            pipe_chain: 0,
            arith_parens: 0,
            in_word: false,
        }
    }
}

/// Linear, quote-aware pre-parse guard that rejects deeply nested subshells /
/// substitutions / braces or long `&&`/`||`/`|` chains before `preprocess_*`,
/// `deno_task_shell::parser::parse`, or `execute_sequence` can overflow a worker stack.
pub(super) fn validate_shell_complexity(cmd: &str) -> Result<(), String> {
    validate_shell_complexity_inner(cmd, 0, 0, 0)
}

fn validate_shell_complexity_inner(
    cmd: &str,
    base_nest: usize,
    base_bool: usize,
    base_pipe: usize,
) -> Result<(), String> {
    let check_limits = |nest: usize, bools: usize, pipes: usize| -> Result<(), String> {
        if nest > MAX_SHELL_NEST_DEPTH {
            return Err(format!(
                "shell parse error: command nesting exceeds maximum depth ({MAX_SHELL_NEST_DEPTH})"
            ));
        }
        if bools + nest.saturating_mul(2) > MAX_SHELL_BOOL_CHAIN {
            return Err(format!(
                "shell parse error: boolean operator chain (&& / ||) exceeds maximum depth ({MAX_SHELL_BOOL_CHAIN})"
            ));
        }
        if pipes + nest.saturating_mul(2) > MAX_SHELL_PIPE_CHAIN {
            return Err(format!(
                "shell parse error: pipeline length (|) exceeds maximum depth ({MAX_SHELL_PIPE_CHAIN})"
            ));
        }
        Ok(())
    };

    check_limits(base_nest, base_bool, base_pipe)?;

    let bytes = cmd.as_bytes();
    let mut stack = vec![ShellScanFrame::new(ShellScanScope::Top)];
    let mut nest_depth = base_nest;
    let mut total_bool = base_bool;
    let mut total_pipe = base_pipe;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        let scope = stack.last().expect("shell scan stack non-empty").kind;

        // Backslash escape: skip escaped character in all non-single-quoted scopes.
        if b == b'\\' && i + 1 < bytes.len() {
            let next_len = cmd[i + 1..].chars().next().map_or(1, char::len_utf8);
            if scope != ShellScanScope::DoubleQuote {
                if let Some(f) = stack.last_mut() {
                    if !matches!(bytes[i + 1], b'\n' | b'\r') {
                        f.in_word = true;
                    }
                }
            }
            i += 1 + next_len;
            continue;
        }

        // Single-quoted literal (not active inside double quotes).
        if b == b'\'' && scope != ShellScanScope::DoubleQuote {
            if let Some(f) = stack.last_mut() {
                f.in_word = true;
            }
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }

        // Double quotes open or close a DoubleQuote scope.
        if b == b'"' {
            if scope == ShellScanScope::DoubleQuote {
                stack.pop();
            } else {
                if let Some(f) = stack.last_mut() {
                    f.in_word = true;
                }
                stack.push(ShellScanFrame::new(ShellScanScope::DoubleQuote));
            }
            i += 1;
            continue;
        }

        // Substitutions active in every non-single-quoted scope (including inside double quotes).
        if bytes[i..].starts_with(b"$((") {
            if let Some(f) = stack.last_mut() {
                f.in_word = true;
            }
            nest_depth += 1;
            check_limits(nest_depth, total_bool, total_pipe)?;
            stack.push(ShellScanFrame::new(ShellScanScope::Arith));
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"$(") {
            if let Some(f) = stack.last_mut() {
                f.in_word = true;
            }
            nest_depth += 1;
            check_limits(nest_depth, total_bool, total_pipe)?;
            stack.push(ShellScanFrame::new(ShellScanScope::CmdSubst));
            i += 2;
            continue;
        }
        if bytes[i..].starts_with(b"${") {
            if let Some(f) = stack.last_mut() {
                f.in_word = true;
            }
            nest_depth += 1;
            check_limits(nest_depth, total_bool, total_pipe)?;
            stack.push(ShellScanFrame::new(ShellScanScope::Param));
            i += 2;
            continue;
        }
        if b == b'`' {
            if let Some(f) = stack.last_mut() {
                f.in_word = true;
            }
            let start = i + 1;
            let mut j = start;
            let mut was_escape = false;
            let mut closed = None;
            while j < bytes.len() {
                let c = bytes[j];
                if c == b'`' && !was_escape {
                    closed = Some(j);
                    break;
                }
                was_escape = c == b'\\';
                j += 1;
            }
            if let Some(end) = closed {
                let inner = cmd[start..end].replace("\\`", "`");
                validate_shell_complexity_inner(&inner, nest_depth + 1, total_bool, total_pipe)?;
                i = end + 1;
            } else {
                // Unclosed backtick — still validate inner depth so `deno_task_shell` isn't fed deep text.
                check_limits(nest_depth + 1, total_bool, total_pipe)?;
                i = bytes.len();
            }
            continue;
        }

        match scope {
            ShellScanScope::DoubleQuote => {
                i += 1;
            }
            ShellScanScope::Arith => {
                match b {
                    b'(' => {
                        if let Some(f) = stack.last_mut() {
                            f.arith_parens += 1;
                        }
                        i += 1;
                    }
                    b')' => {
                        let close_arith = stack
                            .last_mut()
                            .map(|f| {
                                if f.arith_parens > 0 {
                                    f.arith_parens -= 1;
                                    false
                                } else {
                                    bytes.get(i + 1) == Some(&b')')
                                }
                            })
                            .unwrap_or(false);
                        if close_arith {
                            if let Some(popped) = stack.pop() {
                                if popped.kind.counts_as_nest() {
                                    nest_depth = nest_depth.saturating_sub(1);
                                }
                            }
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    _ => i += 1,
                }
            }
            ShellScanScope::Param => {
                if b == b'}' {
                    if let Some(popped) = stack.pop() {
                        if popped.kind.counts_as_nest() {
                            nest_depth = nest_depth.saturating_sub(1);
                        }
                    }
                }
                i += 1;
            }
            ShellScanScope::Top
            | ShellScanScope::Subshell
            | ShellScanScope::CmdSubst
            | ShellScanScope::Brace => {
                match b {
                    b' ' | b'\t' | b'\r' => {
                        if let Some(f) = stack.last_mut() {
                            f.in_word = false;
                        }
                        i += 1;
                    }
                    b'#' if !stack.last().is_some_and(|f| f.in_word) => {
                        while i < bytes.len() && bytes[i] != b'\n' {
                            i += 1;
                        }
                    }
                    b';' | b'\n' => {
                        if let Some(f) = stack.last_mut() {
                            total_bool = total_bool.saturating_sub(f.bool_chain);
                            total_pipe = total_pipe.saturating_sub(f.pipe_chain);
                            f.bool_chain = 0;
                            f.pipe_chain = 0;
                            f.in_word = false;
                        }
                        i += 1;
                    }
                    b'&' => {
                        if bytes.get(i + 1) == Some(&b'&') {
                            if let Some(f) = stack.last_mut() {
                                f.bool_chain += 1;
                                total_bool += 1;
                                total_pipe = total_pipe.saturating_sub(f.pipe_chain);
                                f.pipe_chain = 0;
                                f.in_word = false;
                            }
                            check_limits(nest_depth, total_bool, total_pipe)?;
                            i += 2;
                        } else if bytes.get(i + 1) == Some(&b'>') {
                            if let Some(f) = stack.last_mut() {
                                f.in_word = false;
                            }
                            i += 2;
                        } else {
                            // Async `&` item separator resets chains in the current SequentialList.
                            if let Some(f) = stack.last_mut() {
                                total_bool = total_bool.saturating_sub(f.bool_chain);
                                total_pipe = total_pipe.saturating_sub(f.pipe_chain);
                                f.bool_chain = 0;
                                f.pipe_chain = 0;
                                f.in_word = false;
                            }
                            i += 1;
                        }
                    }
                    b'|' => {
                        if bytes.get(i + 1) == Some(&b'|') {
                            if let Some(f) = stack.last_mut() {
                                f.bool_chain += 1;
                                total_bool += 1;
                                total_pipe = total_pipe.saturating_sub(f.pipe_chain);
                                f.pipe_chain = 0;
                                f.in_word = false;
                            }
                            check_limits(nest_depth, total_bool, total_pipe)?;
                            i += 2;
                        } else {
                            if let Some(f) = stack.last_mut() {
                                f.pipe_chain += 1;
                                total_pipe += 1;
                                f.in_word = false;
                            }
                            check_limits(nest_depth, total_bool, total_pipe)?;
                            i += if bytes.get(i + 1) == Some(&b'&') { 2 } else { 1 };
                        }
                    }
                    b'>' | b'<' => {
                        if let Some(f) = stack.last_mut() {
                            f.in_word = false;
                        }
                        let two = bytes.get(i..i + 2);
                        if matches!(
                            two,
                            Some(b">>" | b">|" | b">&" | b"<<" | b"<&")
                        ) {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    b'(' => {
                        nest_depth += 1;
                        check_limits(nest_depth, total_bool, total_pipe)?;
                        stack.push(ShellScanFrame::new(ShellScanScope::Subshell));
                        i += 1;
                    }
                    b')' => {
                        if let Some(pos) = stack.iter().rposition(|f| {
                            matches!(f.kind, ShellScanScope::Subshell | ShellScanScope::CmdSubst)
                        }) {
                            while stack.len() > pos {
                                if let Some(popped) = stack.pop() {
                                    if popped.kind.counts_as_nest() {
                                        nest_depth = nest_depth.saturating_sub(1);
                                    }
                                    total_bool = total_bool.saturating_sub(popped.bool_chain);
                                    total_pipe = total_pipe.saturating_sub(popped.pipe_chain);
                                }
                            }
                        }
                        i += 1;
                    }
                    b'{' => {
                        if let Some(f) = stack.last_mut() {
                            f.in_word = true;
                        }
                        nest_depth += 1;
                        check_limits(nest_depth, total_bool, total_pipe)?;
                        stack.push(ShellScanFrame::new(ShellScanScope::Brace));
                        i += 1;
                    }
                    b'}' => {
                        if stack.last().is_some_and(|f| f.kind == ShellScanScope::Brace) {
                            if let Some(popped) = stack.pop() {
                                nest_depth = nest_depth.saturating_sub(1);
                                total_bool = total_bool.saturating_sub(popped.bool_chain);
                                total_pipe = total_pipe.saturating_sub(popped.pipe_chain);
                            }
                        } else if let Some(f) = stack.last_mut() {
                            f.in_word = true;
                        }
                        i += 1;
                    }
                    _ => {
                        if let Some(f) = stack.last_mut() {
                            f.in_word = true;
                        }
                        i += 1;
                    }
                }
            }
        }
    }

    Ok(())
}

fn is_option_value_equals(bytes: &[u8], i: usize) -> bool {
    if i == 0 || bytes[i - 1] != b'=' {
        return false;
    }
    let mut j = i - 1;
    while j > 0 && !is_shell_op_byte(bytes[j - 1]) {
        j -= 1;
    }
    bytes.get(j) == Some(&b'-')
}

fn msys_drive_exists(letter: u8) -> bool {
    let idx = letter.to_ascii_uppercase().wrapping_sub(b'A');
    if idx >= 26 {
        return false;
    }
    #[cfg(windows)]
    {
        // SAFETY: GetLogicalDrives takes no parameters and returns a bitmask of available drives.
        let mask = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
        mask == 0 || (mask & (1u32 << idx)) != 0
    }
    #[cfg(not(windows))]
    {
        true
    }
}

fn find_cmd_subst_close(cmd: &str, start_paren: usize) -> Option<usize> {
    find_cmd_subst_close_depth(cmd, start_paren, 0)
}

fn find_cmd_subst_close_depth(cmd: &str, start_paren: usize, rec_depth: usize) -> Option<usize> {
    if rec_depth > MAX_SHELL_NEST_DEPTH {
        return None;
    }
    // `start_paren` points at `(` of `$(`
    let bytes = cmd.as_bytes();
    let mut i = start_paren + 1;
    let mut depth = 1usize;
    let mut in_sq = false;
    let mut in_dq = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
        } else if in_dq {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else if b == b'"' {
                in_dq = false;
                i += 1;
            } else if bytes[i..].starts_with(b"$((") {
                i = find_arith_close_depth(cmd, i, rec_depth + 1)?;
            } else if bytes[i..].starts_with(b"$(") {
                i = find_cmd_subst_close_depth(cmd, i + 1, rec_depth + 1)?;
            } else {
                i += 1;
            }
        } else if b == b'\'' {
            in_sq = true;
            i += 1;
        } else if b == b'"' {
            in_dq = true;
            i += 1;
        } else if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
        } else if bytes[i..].starts_with(b"$((") {
            i = find_arith_close_depth(cmd, i, rec_depth + 1)?;
        } else if bytes[i..].starts_with(b"$(") {
            i = find_cmd_subst_close_depth(cmd, i + 1, rec_depth + 1)?;
        } else if b == b'(' {
            depth += 1;
            i += 1;
        } else if b == b')' {
            depth -= 1;
            i += 1;
            if depth == 0 {
                return Some(i);
            }
        } else {
            i += 1;
        }
    }
    None
}

fn find_arith_close(cmd: &str, start: usize) -> Option<usize> {
    find_arith_close_depth(cmd, start, 0)
}

fn find_arith_close_depth(cmd: &str, start: usize, rec_depth: usize) -> Option<usize> {
    if rec_depth > MAX_SHELL_NEST_DEPTH {
        return None;
    }
    // `start` points at `$` of `$((`
    let bytes = cmd.as_bytes();
    if !bytes.get(start..)?.starts_with(b"$((") {
        return None;
    }
    let mut i = start + 3;
    let mut paren_depth = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"$((") {
            i = find_arith_close_depth(cmd, i, rec_depth + 1)?;
            continue;
        }
        if bytes[i..].starts_with(b"$(") {
            i = find_cmd_subst_close_depth(cmd, i + 1, rec_depth + 1)?;
            continue;
        }
        match bytes[i] {
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                if paren_depth > 0 {
                    paren_depth -= 1;
                    i += 1;
                } else if bytes.get(i + 1) == Some(&b')') {
                    return Some(i + 2);
                } else {
                    return None;
                }
            }
            b'\'' => {
                // Skip quoted literal so any quote inside doesn't confuse parens (parser will reject quotes later)
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ArithTok {
    Num(u64),
    Ident(String),
    SubstPlaceholder,
    LParen,
    RParen,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Power,
    Bang,
    Tilde,
    Shl,
    Shr,
    Lt,
    Le,
    Gt,
    Ge,
    EqEq,
    NotEq,
    BitAnd,
    BitXor,
    BitOr,
    LogAnd,
    LogOr,
    Question,
    Colon,
}

fn parse_unsigned_int_literal(s: &str) -> Result<u64, String> {
    let map_err = |e: std::num::ParseIntError| {
        if *e.kind() == std::num::IntErrorKind::PosOverflow {
            format!("integer overflow `{s}`")
        } else {
            format!("invalid integer literal `{s}`")
        }
    };
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() {
            return Err(format!("invalid integer literal `{s}`"));
        }
        u64::from_str_radix(hex, 16).map_err(map_err)
    } else if s.len() > 1 && s.starts_with('0') && s.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        u64::from_str_radix(&s[1..], 8).map_err(map_err)
    } else {
        s.parse::<u64>().map_err(map_err)
    }
}

fn parse_int_literal(s: &str) -> Result<i64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
        (true, r.trim_start())
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (false, r.trim_start())
    } else {
        (false, trimmed)
    };
    let mag = parse_unsigned_int_literal(rest)?;
    if neg {
        if mag == (i64::MAX as u64) + 1 {
            Ok(i64::MIN)
        } else if mag <= i64::MAX as u64 {
            Ok(-(mag as i64))
        } else {
            Err(format!("integer overflow `{s}`"))
        }
    } else {
        i64::try_from(mag).map_err(|_| format!("integer overflow `{s}`"))
    }
}

fn tokenize_arith(expr: &str, allow_subst_placeholders: bool) -> Result<Vec<ArithTok>, String> {
    let bytes = expr.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if allow_subst_placeholders && b == b'$' {
            if bytes[i..].starts_with(b"$(") {
                let end = find_cmd_subst_close(expr, i + 1)
                    .ok_or_else(|| "unclosed command substitution inside $(( ))".to_string())?;
                toks.push(ArithTok::SubstPlaceholder);
                i = end;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'{') {
                let mut k = i + 2;
                while k < bytes.len() && bytes[k] != b'}' {
                    k += 1;
                }
                if k >= bytes.len() {
                    return Err("unclosed `${...}` inside $(( ))".to_string());
                }
                toks.push(ArithTok::SubstPlaceholder);
                i = k + 1;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'?') {
                toks.push(ArithTok::SubstPlaceholder);
                i += 2;
                continue;
            }
            if bytes.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') {
                let mut k = i + 2;
                while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
                    k += 1;
                }
                toks.push(ArithTok::SubstPlaceholder);
                i = k;
                continue;
            }
            return Err("unexpected `$` in arithmetic expression".to_string());
        }
        if allow_subst_placeholders && b == b'`' {
            let mut k = i + 1;
            while k < bytes.len() && bytes[k] != b'`' {
                if bytes[k] == b'\\' && k + 1 < bytes.len() {
                    k += 2;
                } else {
                    k += 1;
                }
            }
            if k >= bytes.len() {
                return Err("unclosed backtick inside $(( ))".to_string());
            }
            toks.push(ArithTok::SubstPlaceholder);
            i = k + 1;
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let mag = parse_unsigned_int_literal(&expr[start..i])?;
            toks.push(ArithTok::Num(mag));
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(ArithTok::Ident(expr[start..i].to_string()));
            continue;
        }
        let two = bytes.get(i..i + 2);
        match two {
            Some(b"**") => { toks.push(ArithTok::Power); i += 2; continue; }
            Some(b"<<") => { toks.push(ArithTok::Shl); i += 2; continue; }
            Some(b">>") => { toks.push(ArithTok::Shr); i += 2; continue; }
            Some(b"<=") => { toks.push(ArithTok::Le); i += 2; continue; }
            Some(b">=") => { toks.push(ArithTok::Ge); i += 2; continue; }
            Some(b"==") => { toks.push(ArithTok::EqEq); i += 2; continue; }
            Some(b"!=") => { toks.push(ArithTok::NotEq); i += 2; continue; }
            Some(b"&&") => { toks.push(ArithTok::LogAnd); i += 2; continue; }
            Some(b"||") => { toks.push(ArithTok::LogOr); i += 2; continue; }
            _ => {}
        }
        let tok = match b {
            b'(' => ArithTok::LParen,
            b')' => ArithTok::RParen,
            b'+' => ArithTok::Plus,
            b'-' => ArithTok::Minus,
            b'*' => ArithTok::Star,
            b'/' => ArithTok::Slash,
            b'%' => ArithTok::Percent,
            b'!' => ArithTok::Bang,
            b'~' => ArithTok::Tilde,
            b'<' => ArithTok::Lt,
            b'>' => ArithTok::Gt,
            b'&' => ArithTok::BitAnd,
            b'^' => ArithTok::BitXor,
            b'|' => ArithTok::BitOr,
            b'?' => ArithTok::Question,
            b':' => ArithTok::Colon,
            _ => {
                let ch = expr[i..].chars().next().unwrap();
                return Err(format!("unexpected character `{ch}` in arithmetic expression"));
            }
        };
        toks.push(tok);
        i += 1;
    }
    Ok(toks)
}

struct ArithParser<'a> {
    toks: &'a [ArithTok],
    pos: usize,
    depth: usize,
    syntax_only: bool,
    lookup_var: &'a dyn Fn(&str) -> Option<String>,
}

impl<'a> ArithParser<'a> {
    fn peek(&self) -> Option<&ArithTok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<&ArithTok> {
        let t = self.toks.get(self.pos);
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_ARITH_DEPTH {
            Err("arithmetic expression nesting limit exceeded".to_string())
        } else {
            Ok(())
        }
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_expr(&mut self) -> Result<i64, String> {
        self.parse_ternary()
    }

    fn parse_ternary(&mut self) -> Result<i64, String> {
        self.enter()?;
        let res = (|| {
            let cond = self.parse_log_or()?;
            if matches!(self.peek(), Some(ArithTok::Question)) {
                self.next();
                let t_val = self.parse_expr()?;
                if !matches!(self.next(), Some(ArithTok::Colon)) {
                    return Err("expected `:` in ternary arithmetic expression".to_string());
                }
                let f_val = self.parse_ternary()?;
                Ok(if cond != 0 { t_val } else { f_val })
            } else {
                Ok(cond)
            }
        })();
        self.leave();
        res
    }

    fn parse_log_or(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_log_and()?;
        while matches!(self.peek(), Some(ArithTok::LogOr)) {
            self.next();
            let rhs = self.parse_log_and()?;
            lhs = i64::from(lhs != 0 || rhs != 0);
        }
        Ok(lhs)
    }

    fn parse_log_and(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_bit_or()?;
        while matches!(self.peek(), Some(ArithTok::LogAnd)) {
            self.next();
            let rhs = self.parse_bit_or()?;
            lhs = i64::from(lhs != 0 && rhs != 0);
        }
        Ok(lhs)
    }

    fn parse_bit_or(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_bit_xor()?;
        while matches!(self.peek(), Some(ArithTok::BitOr)) {
            self.next();
            let rhs = self.parse_bit_xor()?;
            lhs |= rhs;
        }
        Ok(lhs)
    }

    fn parse_bit_xor(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_bit_and()?;
        while matches!(self.peek(), Some(ArithTok::BitXor)) {
            self.next();
            let rhs = self.parse_bit_and()?;
            lhs ^= rhs;
        }
        Ok(lhs)
    }

    fn parse_bit_and(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_eq()?;
        while matches!(self.peek(), Some(ArithTok::BitAnd)) {
            self.next();
            let rhs = self.parse_eq()?;
            lhs &= rhs;
        }
        Ok(lhs)
    }

    fn parse_eq(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_rel()?;
        while let Some(op @ (ArithTok::EqEq | ArithTok::NotEq)) = self.peek().cloned() {
            self.next();
            let rhs = self.parse_rel()?;
            lhs = i64::from(match op {
                ArithTok::EqEq => lhs == rhs,
                ArithTok::NotEq => lhs != rhs,
                _ => unreachable!(),
            });
        }
        Ok(lhs)
    }

    fn parse_rel(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_shift()?;
        while let Some(op @ (ArithTok::Lt | ArithTok::Le | ArithTok::Gt | ArithTok::Ge)) =
            self.peek().cloned()
        {
            self.next();
            let rhs = self.parse_shift()?;
            lhs = i64::from(match op {
                ArithTok::Lt => lhs < rhs,
                ArithTok::Le => lhs <= rhs,
                ArithTok::Gt => lhs > rhs,
                ArithTok::Ge => lhs >= rhs,
                _ => unreachable!(),
            });
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_add()?;
        while let Some(op @ (ArithTok::Shl | ArithTok::Shr)) = self.peek().cloned() {
            self.next();
            let rhs = self.parse_add()?;
            let shift = (rhs as u32) & 63;
            lhs = match op {
                ArithTok::Shl => lhs.wrapping_shl(shift),
                ArithTok::Shr => lhs.wrapping_shr(shift),
                _ => unreachable!(),
            };
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_mul()?;
        while let Some(op @ (ArithTok::Plus | ArithTok::Minus)) = self.peek().cloned() {
            self.next();
            let rhs = self.parse_mul()?;
            lhs = match op {
                ArithTok::Plus => lhs.wrapping_add(rhs),
                ArithTok::Minus => lhs.wrapping_sub(rhs),
                _ => unreachable!(),
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_pow()?;
        while let Some(op @ (ArithTok::Star | ArithTok::Slash | ArithTok::Percent)) =
            self.peek().cloned()
        {
            self.next();
            let rhs = self.parse_pow()?;
            if self.syntax_only {
                lhs = 1;
            } else {
                lhs = match op {
                    ArithTok::Star => lhs.wrapping_mul(rhs),
                    ArithTok::Slash => {
                        if rhs == 0 {
                            return Err("arithmetic division by zero".to_string());
                        }
                        lhs.checked_div(rhs)
                            .ok_or_else(|| "integer overflow in division".to_string())?
                    }
                    ArithTok::Percent => {
                        if rhs == 0 {
                            return Err("arithmetic division by zero".to_string());
                        }
                        lhs.checked_rem(rhs)
                            .ok_or_else(|| "integer overflow in remainder".to_string())?
                    }
                    _ => unreachable!(),
                };
            }
        }
        Ok(lhs)
    }

    fn parse_pow(&mut self) -> Result<i64, String> {
        self.enter()?;
        let res = (|| {
            let base = self.parse_unary()?;
            if matches!(self.peek(), Some(ArithTok::Power)) {
                self.next();
                let exp = self.parse_pow()?;
                if self.syntax_only {
                    Ok(1)
                } else if exp < 0 {
                    Err("negative exponent in integer arithmetic".to_string())
                } else {
                    Ok(base.wrapping_pow(exp as u32))
                }
            } else {
                Ok(base)
            }
        })();
        self.leave();
        res
    }

    fn parse_unary(&mut self) -> Result<i64, String> {
        self.enter()?;
        let res = match self.peek().cloned() {
            Some(ArithTok::Plus) => {
                self.next();
                self.parse_unary()
            }
            Some(ArithTok::Minus) => {
                self.next();
                if matches!(self.peek(), Some(ArithTok::Num(mag)) if *mag == (i64::MAX as u64) + 1) {
                    self.next();
                    Ok(i64::MIN)
                } else if matches!(
                    self.toks.get(self.pos..self.pos + 3),
                    Some([ArithTok::LParen, ArithTok::Num(mag), ArithTok::RParen])
                        if *mag == (i64::MAX as u64) + 1
                ) {
                    self.pos += 3;
                    Ok(i64::MIN)
                } else {
                    self.parse_unary()?
                        .checked_neg()
                        .ok_or_else(|| "integer overflow in unary negation".to_string())
                }
            }
            Some(ArithTok::Bang) => {
                self.next();
                Ok(i64::from(self.parse_unary()? == 0))
            }
            Some(ArithTok::Tilde) => {
                self.next();
                Ok(!self.parse_unary()?)
            }
            _ => self.parse_primary(),
        };
        self.leave();
        res
    }

    fn parse_primary(&mut self) -> Result<i64, String> {
        match self.next().cloned() {
            Some(ArithTok::Num(mag)) => {
                i64::try_from(mag).map_err(|_| format!("integer overflow `{mag}`"))
            }
            Some(ArithTok::SubstPlaceholder) => {
                if self.syntax_only {
                    Ok(1)
                } else {
                    Err("unexpected unexpanded substitution".to_string())
                }
            }
            Some(ArithTok::Ident(name)) => {
                if self.syntax_only {
                    Ok(1)
                } else {
                    match (self.lookup_var)(&name) {
                        Some(raw) => parse_int_literal(&raw),
                        None => Ok(0),
                    }
                }
            }
            Some(ArithTok::LParen) => {
                let val = self.parse_expr()?;
                if !matches!(self.next(), Some(ArithTok::RParen)) {
                    return Err("expected `)` in arithmetic expression".to_string());
                }
                Ok(val)
            }
            Some(other) => Err(format!("unexpected token `{other:?}` in arithmetic expression")),
            None => Err("unexpected end of arithmetic expression".to_string()),
        }
    }
}

pub(super) fn eval_arith_expr(
    expr: &str,
    lookup_var: &dyn Fn(&str) -> Option<String>,
) -> Result<i64, String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err("empty arithmetic expression".to_string());
    }
    let toks = tokenize_arith(trimmed, false)?;
    let mut parser = ArithParser {
        toks: &toks,
        pos: 0,
        depth: 0,
        syntax_only: false,
        lookup_var,
    };
    let val = parser.parse_expr()?;
    if parser.pos != toks.len() {
        return Err("unexpected trailing tokens in arithmetic expression".to_string());
    }
    Ok(val)
}

fn validate_arith_syntax(expr: &str) -> Result<bool, String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err("empty arithmetic expression".to_string());
    }
    let toks = tokenize_arith(trimmed, true)?;
    let has_dynamic = toks
        .iter()
        .any(|t| matches!(t, ArithTok::Ident(_) | ArithTok::SubstPlaceholder));
    if !has_dynamic {
        let mut parser = ArithParser {
            toks: &toks,
            pos: 0,
            depth: 0,
            syntax_only: false,
            lookup_var: &|_| None,
        };
        let _ = parser.parse_expr()?;
        if parser.pos != toks.len() {
            return Err("unexpected trailing tokens in arithmetic expression".to_string());
        }
        return Ok(false);
    }
    let mut parser = ArithParser {
        toks: &toks,
        pos: 0,
        depth: 0,
        syntax_only: true,
        lookup_var: &|_| None,
    };
    let _ = parser.parse_expr()?;
    if parser.pos != toks.len() {
        return Err("unexpected trailing tokens in arithmetic expression".to_string());
    }
    Ok(true)
}

/// Validates and expands/rewrites POSIX `$(( ... ))` arithmetic expressions before `deno_task_shell::parser::parse`.
pub(super) fn preprocess_arithmetic(cmd: &str) -> Result<String, String> {
    preprocess_arithmetic_depth(cmd, 0)
}

fn preprocess_arithmetic_depth(cmd: &str, depth: usize) -> Result<String, String> {
    if depth > MAX_SHELL_NEST_DEPTH {
        return Err(format!(
            "shell parse error: arithmetic expansion nesting exceeds maximum depth ({MAX_SHELL_NEST_DEPTH})"
        ));
    }
    if !cmd.contains("$((") {
        return Ok(cmd.to_string());
    }
    let bytes = cmd.as_bytes();
    let mut out = String::with_capacity(cmd.len() + 16);
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            let ch = cmd[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        if !in_dq && b == b'\'' {
            in_sq = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = !in_dq;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            let next_ch = cmd[i + 1..].chars().next().unwrap();
            out.push('\\');
            out.push(next_ch);
            i += 1 + next_ch.len_utf8();
            continue;
        }
        if !in_dq && b == b'#' && (i == 0 || is_shell_op_byte(bytes[i - 1])) {
            while i < bytes.len() && bytes[i] != b'\n' {
                let ch = cmd[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if in_dq && bytes[i..].starts_with(b"$(") && !bytes[i..].starts_with(b"$((") {
            if let Some(end) = find_cmd_subst_close_depth(cmd, i + 1, depth) {
                out.push_str("$(");
                out.push_str(&preprocess_arithmetic_depth(&cmd[i + 2..end - 1], depth + 1)?);
                out.push(')');
                i = end;
                continue;
            }
        }
        if bytes[i..].starts_with(b"$((") {
            if depth >= MAX_SHELL_NEST_DEPTH {
                return Err(format!(
                    "shell parse error: arithmetic expansion nesting exceeds maximum depth ({MAX_SHELL_NEST_DEPTH})"
                ));
            }
            let end = find_arith_close_depth(cmd, i, depth).ok_or_else(|| {
                "shell parse error: unclosed arithmetic expansion `$(()`".to_string()
            })?;
            let raw_inner = &cmd[i + 3..end - 2];
            let inner = preprocess_arithmetic_depth(raw_inner, depth + 1)?;
            let is_dynamic = validate_arith_syntax(&inner)
                .map_err(|e| format!("shell parse error: {e} in `$(({raw_inner}))`"))?;
            if !is_dynamic {
                let val = eval_arith_expr(&inner, &|_| None)
                    .map_err(|e| format!("shell parse error: {e} in `$(({raw_inner}))`"))?;
                out.push_str(&val.to_string());
            } else if !inner.contains('$') && !inner.contains('`') {
                out.push_str(&format!("$({ARITH_EXEC_INTERNAL} '{inner}')"));
            } else {
                out.push_str(&format!("$({ARITH_EXEC_INTERNAL} \"{inner}\")"));
            }
            i = end;
            continue;
        }

        let ch = cmd[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ParamOp<'a> {
    Value,
    Len,
    Default { colon: bool, word: &'a str },
    Assign { colon: bool, word: &'a str },
    Alternate { colon: bool, word: &'a str },
    Error { colon: bool, word: &'a str },
    StripPrefix { longest: bool, pat: &'a str },
    StripSuffix { longest: bool, pat: &'a str },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParamSpec<'a> {
    pub var: &'a str,
    pub op: ParamOp<'a>,
}

fn is_valid_param_var_name(name: &str) -> bool {
    if name == "?" {
        return true;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(super) fn parse_param_spec(body: &str) -> Result<ParamSpec<'_>, String> {
    if body.is_empty() {
        return Err("shell parse error: empty parameter expansion `${}`".to_string());
    }
    if let Some(rest) = body.strip_prefix('#') {
        if is_valid_param_var_name(rest) {
            return Ok(ParamSpec {
                var: rest,
                op: ParamOp::Len,
            });
        }
        return Err(format!(
            "shell parse error: unsupported parameter expansion `${{{body}}}`"
        ));
    }
    let var_len = if body.starts_with('?') {
        1
    } else {
        let bytes = body.as_bytes();
        if !bytes[0].is_ascii_alphabetic() && bytes[0] != b'_' {
            return Err(format!(
                "shell parse error: unsupported parameter expansion `${{{body}}}`"
            ));
        }
        let mut k = 1usize;
        while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
            k += 1;
        }
        k
    };
    let var = &body[..var_len];
    let tail = &body[var_len..];
    if tail.is_empty() {
        return Ok(ParamSpec {
            var,
            op: ParamOp::Value,
        });
    }
    let op = if let Some(rest) = tail.strip_prefix(':') {
        if let Some(word) = rest.strip_prefix('-') {
            ParamOp::Default { colon: true, word }
        } else if let Some(word) = rest.strip_prefix('=') {
            ParamOp::Assign { colon: true, word }
        } else if let Some(word) = rest.strip_prefix('+') {
            ParamOp::Alternate { colon: true, word }
        } else if let Some(word) = rest.strip_prefix('?') {
            ParamOp::Error { colon: true, word }
        } else {
            return Err(format!(
                "shell parse error: unsupported parameter expansion `${{{body}}}`"
            ));
        }
    } else if let Some(word) = tail.strip_prefix('-') {
        ParamOp::Default { colon: false, word }
    } else if let Some(word) = tail.strip_prefix('=') {
        ParamOp::Assign { colon: false, word }
    } else if let Some(word) = tail.strip_prefix('+') {
        ParamOp::Alternate { colon: false, word }
    } else if let Some(word) = tail.strip_prefix('?') {
        ParamOp::Error { colon: false, word }
    } else if let Some(pat) = tail.strip_prefix("##") {
        ParamOp::StripPrefix { longest: true, pat }
    } else if let Some(pat) = tail.strip_prefix('#') {
        ParamOp::StripPrefix {
            longest: false,
            pat,
        }
    } else if let Some(pat) = tail.strip_prefix("%%") {
        ParamOp::StripSuffix { longest: true, pat }
    } else if let Some(pat) = tail.strip_prefix('%') {
        ParamOp::StripSuffix {
            longest: false,
            pat,
        }
    } else {
        return Err(format!(
            "shell parse error: unsupported parameter expansion `${{{body}}}`"
        ));
    };
    Ok(ParamSpec { var, op })
}

fn find_param_close(cmd: &str, dollar_pos: usize) -> Option<usize> {
    let bytes = cmd.as_bytes();
    let mut i = dollar_pos + 2;
    let mut brace_depth = 1usize;
    let mut in_sq = false;
    let mut in_dq = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            let ch = cmd[i..].chars().next()?;
            i += ch.len_utf8();
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            let next_ch = cmd[i + 1..].chars().next()?;
            i += 1 + next_ch.len_utf8();
            continue;
        }
        if b == b'\'' && !in_dq {
            in_sq = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"$(") {
            i = find_cmd_subst_close(cmd, i + 1)?;
            continue;
        }
        if bytes[i..].starts_with(b"${") {
            brace_depth += 1;
            i += 2;
            continue;
        }
        if b == b'}' {
            brace_depth -= 1;
            if brace_depth == 0 {
                return Some(i + 1);
            }
            i += 1;
            continue;
        }
        let ch = cmd[i..].chars().next()?;
        i += ch.len_utf8();
    }
    None
}

pub(super) fn encode_hex(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(s.len() * 2);
    for &b in s.as_bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub(super) fn decode_hex(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("invalid parameter encoding".to_string());
    }
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut raw = Vec::with_capacity(bytes.len() / 2);
    for &[b0, b1] in bytes.as_chunks::<2>().0 {
        let hi = hex_val(b0).ok_or_else(|| "invalid parameter hex".to_string())?;
        let lo = hex_val(b1).ok_or_else(|| "invalid parameter hex".to_string())?;
        raw.push((hi << 4) | lo);
    }
    String::from_utf8(raw).map_err(|_| "non-utf8 parameter spec".to_string())
}

/// Validates and rewrites POSIX `${...}` parameter expansions before `$(( ))` and `parser::parse`.
pub(super) fn preprocess_param_expansions(cmd: &str) -> Result<String, String> {
    preprocess_param_expansions_depth(cmd, 0)
}

fn preprocess_param_expansions_depth(cmd: &str, depth: usize) -> Result<String, String> {
    if depth > MAX_SHELL_NEST_DEPTH {
        return Err(format!(
            "shell parse error: parameter expansion nesting exceeds maximum depth ({MAX_SHELL_NEST_DEPTH})"
        ));
    }
    if !cmd.contains("${") {
        return Ok(cmd.to_string());
    }
    let bytes = cmd.as_bytes();
    let mut out = String::with_capacity(cmd.len() + 32);
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            let ch = cmd[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        if !in_dq && b == b'\'' {
            in_sq = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = !in_dq;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            let next_ch = cmd[i + 1..].chars().next().unwrap();
            out.push('\\');
            out.push(next_ch);
            i += 1 + next_ch.len_utf8();
            continue;
        }
        if !in_dq && b == b'#' && (i == 0 || is_shell_op_byte(bytes[i - 1])) {
            while i < bytes.len() && bytes[i] != b'\n' {
                let ch = cmd[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if in_dq && bytes[i..].starts_with(b"$(") && !bytes[i..].starts_with(b"$((") {
            if let Some(end) = find_cmd_subst_close_depth(cmd, i + 1, depth) {
                out.push_str("$(");
                out.push_str(&preprocess_param_expansions_depth(&cmd[i + 2..end - 1], depth + 1)?);
                out.push(')');
                i = end;
                continue;
            }
        }
        if bytes[i..].starts_with(b"${") {
            let close = find_param_close(cmd, i)
                .ok_or_else(|| "shell parse error: unclosed parameter expansion `${`".to_string())?;
            let body = &cmd[i + 2..close - 1];
            let _spec = parse_param_spec(body)?;
            out.push_str(&format!("$({PARAM_EXEC_INTERNAL} {})", encode_hex(body)));
            i = close;
            continue;
        }
        let ch = cmd[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

#[derive(Clone)]
enum GlobTok {
    Star,
    Any,
    Literal(char),
    Class {
        negated: bool,
        items: Vec<(char, char)>,
    },
}

fn compile_param_glob(pat: &str) -> Vec<GlobTok> {
    let chars: Vec<char> = pat.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '\\' if i + 1 < chars.len() => {
                toks.push(GlobTok::Literal(chars[i + 1]));
                i += 2;
            }
            '*' => {
                if !matches!(toks.last(), Some(GlobTok::Star)) {
                    toks.push(GlobTok::Star);
                }
                i += 1;
            }
            '?' => {
                toks.push(GlobTok::Any);
                i += 1;
            }
            '[' => {
                let mut j = i + 1;
                let negated = j < chars.len() && matches!(chars[j], '!' | '^');
                if negated {
                    j += 1;
                }
                let mut items = Vec::new();
                let mut closed = false;
                if j < chars.len() && chars[j] == ']' {
                    items.push((']', ']'));
                    j += 1;
                }
                while j < chars.len() {
                    if chars[j] == ']' {
                        closed = true;
                        j += 1;
                        break;
                    }
                    let start_c = if chars[j] == '\\' && j + 1 < chars.len() {
                        j += 1;
                        let c = chars[j];
                        j += 1;
                        c
                    } else {
                        let c = chars[j];
                        j += 1;
                        c
                    };
                    if j + 1 < chars.len() && chars[j] == '-' && chars[j + 1] != ']' {
                        j += 1;
                        let end_c = if chars[j] == '\\' && j + 1 < chars.len() {
                            j += 1;
                            let c = chars[j];
                            j += 1;
                            c
                        } else {
                            let c = chars[j];
                            j += 1;
                            c
                        };
                        let (lo, hi) = if start_c <= end_c {
                            (start_c, end_c)
                        } else {
                            (end_c, start_c)
                        };
                        items.push((lo, hi));
                    } else {
                        items.push((start_c, start_c));
                    }
                }
                if closed {
                    toks.push(GlobTok::Class { negated, items });
                    i = j;
                } else {
                    toks.push(GlobTok::Literal('['));
                    i += 1;
                }
            }
            c => {
                toks.push(GlobTok::Literal(c));
                i += 1;
            }
        }
    }
    toks
}

fn param_glob_matches(toks: &[GlobTok], text: &str) -> bool {
    let sc: Vec<char> = text.chars().collect();
    let m = sc.len();
    let mut dp = vec![false; m + 1];
    dp[0] = true;
    for tok in toks {
        let mut next = vec![false; m + 1];
        match tok {
            GlobTok::Star => {
                let mut seen = false;
                for j in 0..=m {
                    seen |= dp[j];
                    next[j] = seen;
                }
            }
            GlobTok::Any => {
                next[1..(m + 1)].copy_from_slice(&dp[..m]);
            }
            GlobTok::Literal(c) => {
                for j in 0..m {
                    if dp[j] && sc[j] == *c {
                        next[j + 1] = true;
                    }
                }
            }
            GlobTok::Class { negated, items } => {
                for j in 0..m {
                    if dp[j] {
                        let ch = sc[j];
                        let in_set = items.iter().any(|&(lo, hi)| ch >= lo && ch <= hi);
                        if in_set != *negated {
                            next[j + 1] = true;
                        }
                    }
                }
            }
        }
        dp = next;
    }
    dp[m]
}

pub(super) fn param_glob_strip(
    val: &str,
    pat: &str,
    from_prefix: bool,
    longest: bool,
) -> String {
    let toks = compile_param_glob(pat);
    let mut bounds: Vec<usize> = val.char_indices().map(|(i, _)| i).collect();
    bounds.push(val.len());
    if from_prefix {
        if longest {
            for &idx in bounds.iter().rev() {
                if param_glob_matches(&toks, &val[..idx]) {
                    return val[idx..].to_string();
                }
            }
        } else {
            for &idx in &bounds {
                if param_glob_matches(&toks, &val[..idx]) {
                    return val[idx..].to_string();
                }
            }
        }
    } else if longest {
        for &idx in &bounds {
            if param_glob_matches(&toks, &val[idx..]) {
                return val[..idx].to_string();
            }
        }
    } else {
        for &idx in bounds.iter().rev() {
            if param_glob_matches(&toks, &val[idx..]) {
                return val[..idx].to_string();
            }
        }
    }
    val.to_string()
}

pub(super) fn parse_head_limit_from_pipeline(inner: &PipelineInner) -> Option<usize> {
    if let PipelineInner::Command(c) = inner {
        if let CommandInner::Simple(s) = &c.inner {
            let first = s
                .args
                .first()
                .and_then(literal_word_text)
                .map(|v| v.to_ascii_lowercase());
            if first.as_deref() == Some("head") {
                let rest: Vec<String> = s.args.iter().skip(1).filter_map(literal_word_text).collect();
                let parsed = PosixArgParser::parse(
                    "head",
                    HEAD_PIPE_FLAGS,
                    &rest,
                    ParseOptions {
                        allow_dash_number: true,
                        ..Default::default()
                    },
                )
                .ok()?;
                if parsed.last_of(&["lines", "bytes"]) == Some("bytes") {
                    return None;
                }
                if let Some(v) = parsed.last_str("lines") {
                    return match parse_slice_line_count(true, v) {
                        Ok(SliceCount::Lines(n)) => Some(n),
                        _ => None,
                    };
                }
                if let Some(num) = parsed.dash_number() {
                    return num.parse::<usize>().ok();
                }
                return Some(10);
            }
        }
    }
    None
}

#[derive(Default)]
pub(super) struct AstWalkInfo {
    pub has_builtin: bool,
    pub used_builtins: HashSet<String>,
    pub has_dynamic_command: bool,
    pub externals: Vec<String>,
    pub builtin_aliases: HashSet<String>,
    pub fetch_pipes: Vec<FetchPipeSpec>,
    pub has_unpiped_fetch: bool,
    pub is_single_fetch: bool,
    pub sim_cwd: Option<PathBuf>,
    pub subst_depth: usize,
    pub extra_env_upper: HashSet<String>,
    pub output_redirects: Vec<PathBuf>,
    pub has_dynamic_output_redirect: bool,
}

fn record_output_redirect(redirect: &Option<parser::Redirect>, info: &mut AstWalkInfo) {
    let Some(redir) = redirect.as_ref() else {
        return;
    };
    if !matches!(redir.op, parser::RedirectOp::Output(_)) {
        return;
    }
    if let IoFile::Word(w) = &redir.io_file {
        if let Some(raw) = literal_argv_word(w) {
            if raw.is_empty() || raw.eq_ignore_ascii_case("NUL") || raw == "/dev/null" {
                return;
            }
            let p = normalize_windows_path(&raw);
            let has_prefix = matches!(p.components().next(), Some(std::path::Component::Prefix(_)));
            if has_prefix && !p.has_root() {
                info.has_dynamic_output_redirect = true;
            } else if p.is_absolute() || has_prefix {
                info.output_redirects.push(p);
            } else if let Some(ref cur) = info.sim_cwd {
                info.output_redirects.push(resolve_arg_path(cur, &raw));
            } else {
                info.has_dynamic_output_redirect = true;
            }
        } else {
            info.has_dynamic_output_redirect = true;
        }
    }
}

fn check_redirect_within_root(
    redirect: &Option<parser::Redirect>,
    sim_cwd: Option<&Path>,
    root: Option<&Path>,
) -> Result<(), String> {
    let (Some(redir), Some(r)) = (redirect.as_ref(), root) else {
        return Ok(());
    };
    match &redir.io_file {
        IoFile::Fd(_) => Ok(()),
        IoFile::Word(w) => {
            let Some(raw) = literal_word_text(w) else {
                return Err(
                    "[blocked by --root: dynamic shell redirection is not allowed under --root]"
                        .to_string(),
                );
            };
            if literal_argv_word(w).is_none() {
                return Err(
                    "[blocked by --root: glob shell redirection is not allowed under --root]"
                        .to_string(),
                );
            }
            if raw.is_empty() {
                return Err(
                    "[blocked by --root: empty shell redirection is not allowed under --root]"
                        .to_string(),
                );
            }
            if raw.eq_ignore_ascii_case("NUL") || raw == "/dev/null" {
                return Ok(());
            }
            let p = normalize_windows_path(&raw);
            let is_abs = p.is_absolute()
                || matches!(p.components().next(), Some(std::path::Component::Prefix(_)));
            let cand = if is_abs {
                p
            } else if let Some(cur) = sim_cwd {
                cur.join(p)
            } else {
                return Err(
                    "[blocked by --root: relative redirection after dynamic/conditional cd is not allowed under --root]"
                        .to_string(),
                );
            };
            check_path_within_root_access(r, &cand, PathAccess::Write)?;

            let p_raw = Path::new(&raw);
            let cand_raw = if p_raw.is_absolute() {
                p_raw.to_path_buf()
            } else if let Some(cur) = sim_cwd {
                cur.join(p_raw)
            } else {
                return Err(
                    "[blocked by --root: relative redirection after dynamic/conditional cd is not allowed under --root]"
                        .to_string(),
                );
            };
            if cand_raw != cand {
                check_path_within_root_access(r, &cand_raw, PathAccess::Write)?;
            }
            Ok(())
        }
    }
}

fn expand_word_parts_for_root_glob(parts: &[WordPart]) -> Result<Vec<Vec<WordPart>>, String> {
    const MAX_BRACE_EXPAND: usize = 256;
    let mut results: Vec<Vec<WordPart>> = vec![Vec::new()];
    for part in parts {
        match part {
            WordPart::Brace(alternatives) => {
                let mut expanded: Vec<Vec<WordPart>> = Vec::new();
                for word in alternatives {
                    expanded.extend(expand_word_parts_for_root_glob(word.parts())?);
                    if expanded.len() > MAX_BRACE_EXPAND {
                        return Err(
                            "[blocked by --root: complex brace glob expansion is not allowed under --root]"
                                .to_string(),
                        );
                    }
                }
                if expanded.is_empty() {
                    continue;
                }
                let mut next = Vec::with_capacity(results.len().saturating_mul(expanded.len()));
                for prefix in &results {
                    for alt in &expanded {
                        if next.len() >= MAX_BRACE_EXPAND {
                            return Err(
                                "[blocked by --root: complex brace glob expansion is not allowed under --root]"
                                    .to_string(),
                            );
                        }
                        let mut combined = Vec::with_capacity(prefix.len() + alt.len());
                        combined.extend(prefix.iter().cloned());
                        combined.extend(alt.iter().cloned());
                        next.push(combined);
                    }
                }
                results = next;
            }
            other => {
                for r in &mut results {
                    r.push(other.clone());
                }
            }
        }
    }
    Ok(results)
}

fn check_flat_glob_within_root(
    parts: &[WordPart],
    sim_cwd: Option<&Path>,
    root: &Path,
    is_cmd_head: bool,
) -> Result<(), String> {
    if is_cmd_head
        && parts.len() == 1
        && matches!(&parts[0], WordPart::Text(t) if t == "[" || t == "]")
    {
        return Ok(());
    }
    if parts.len() == 1 && matches!(&parts[0], WordPart::Text(t) if t == "[" || t == "]") {
        return Ok(());
    }

    let has_unquoted_glob = parts.iter().any(|p| match p {
        WordPart::Text(t) => t.bytes().any(|b| matches!(b, b'*' | b'?' | b'[')),
        _ => false,
    });
    if !has_unquoted_glob {
        return Ok(());
    }

    let mut pattern_text = String::new();
    for p in parts {
        match p {
            WordPart::Text(t) => pattern_text.push_str(t),
            WordPart::Quoted(inner) => {
                for ip in inner {
                    if let WordPart::Text(t) = ip {
                        for c in t.chars() {
                            if matches!(c, '?' | '*' | '[' | ']') {
                                pattern_text.push('[');
                                pattern_text.push(c);
                                pattern_text.push(']');
                            } else {
                                pattern_text.push(c);
                            }
                        }
                    } else {
                        return Err(
                            "[blocked by --root: dynamic glob expansion is not allowed under --root]"
                                .to_string(),
                        );
                    }
                }
            }
            WordPart::Tilde => {
                return Err(
                    "[blocked by --root: tilde glob expansion is not allowed under --root]"
                        .to_string(),
                );
            }
            WordPart::Variable(_) | WordPart::Command(_) => {
                return Err(
                    "[blocked by --root: dynamic glob expansion is not allowed under --root]"
                        .to_string(),
                );
            }
            WordPart::Brace(_) => {}
        }
    }

    let first_glob = pattern_text
        .find(['*', '?', '['])
        .unwrap_or(pattern_text.len());
    let after_glob = &pattern_text[first_glob..];
    if pattern_text.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(
            "[blocked by --root: parent traversal inside glob is not allowed under --root]"
                .to_string(),
        );
    }
    let _ = after_glob;

    let static_prefix = &pattern_text[..first_glob];
    let lower_prefix = static_prefix.to_ascii_lowercase();
    if lower_prefix.starts_with("http://") || lower_prefix.starts_with("https://") {
        if sim_cwd.is_none() {
            return Err(
                "[blocked by --root: URL/glob after dynamic/conditional cd is not allowed under --root]"
                    .to_string(),
            );
        }
        return Ok(());
    }
    let dir_prefix = match static_prefix.rfind(['/', '\\']) {
        Some(idx) => &static_prefix[..=idx],
        None => ".",
    };
    let norm_prefix = normalize_windows_path(dir_prefix);
    let is_abs = norm_prefix.is_absolute()
        || matches!(
            norm_prefix.components().next(),
            Some(std::path::Component::Prefix(_))
        );
    let cand = if is_abs {
        norm_prefix
    } else if let Some(cur) = sim_cwd {
        cur.join(norm_prefix)
    } else {
        return Err(
            "[blocked by --root: relative glob after dynamic/conditional cd is not allowed under --root]"
                .to_string(),
        );
    };
    check_path_within_root_access(root, &cand, PathAccess::Read)?;
    Ok(())
}

fn check_word_globs_within_root(
    word: &parser::Word,
    sim_cwd: Option<&Path>,
    root: &Path,
    is_cmd_head: bool,
) -> Result<(), String> {
    let expanded = expand_word_parts_for_root_glob(word.parts())?;
    for parts in expanded {
        check_flat_glob_within_root(&parts, sim_cwd, root, is_cmd_head)?;
    }
    Ok(())
}

pub(super) fn collect_ast_commands(
    list: &SequentialList,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
) -> Result<(), String> {
    if info.sim_cwd.is_none() {
        info.sim_cwd = Some(cwd.to_path_buf());
    }
    if list.items.len() == 1 {
        if let Sequence::Pipeline(p) = &list.items[0].sequence {
            if let PipelineInner::Command(c) = &p.inner {
                if c.redirect.is_none() {
                    if let CommandInner::Simple(s) = &c.inner {
                        let first_lower = s
                            .args
                            .first()
                            .and_then(literal_word_text)
                            .map(|v| v.to_ascii_lowercase());
                        if first_lower.as_deref() == Some("fetch") {
                            info.is_single_fetch = true;
                        }
                    }
                }
            }
        }
    }
    collect_ast_commands_inner(list, cwd, root, info, false)
}

fn collect_ast_commands_inner(
    list: &SequentialList,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
    may_continue_on_fail: bool,
) -> Result<(), String> {
    for (idx, item) in list.items.iter().enumerate() {
        let item_may_continue = may_continue_on_fail || (idx + 1 < list.items.len());
        collect_sequence_inner(&item.sequence, cwd, root, info, item_may_continue)?;
    }
    Ok(())
}

fn collect_sequence_inner(
    seq: &Sequence,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
    may_continue_on_fail: bool,
) -> Result<(), String> {
    match seq {
        Sequence::ShellVar(ev) => {
            if root.is_some() && ev.name.eq_ignore_ascii_case("PWD") {
                return Err(
                    "[blocked by --root: direct PWD assignment is not allowed under --root]"
                        .to_string(),
                );
            }
            if ev.name.bytes().any(|b| b.is_ascii_lowercase()) {
                let upper = ev.name.to_ascii_uppercase();
                if upper == "PWD"
                    || std::env::var_os(&ev.name).is_some()
                    || info.extra_env_upper.contains(&upper)
                {
                    return Err(format!(
                        "`{}=` collides with an environment variable (names are case-insensitive on Windows): use another name, or `export` to override it",
                        ev.name
                    ));
                }
            }
            info.has_builtin = true;
            if let Some(r) = root {
                check_word_globs_within_root(&ev.value, info.sim_cwd.as_deref(), r, false)?;
            }
            collect_word_subcommands(&ev.value, cwd, root, info)?;
        }
        Sequence::Pipeline(p) => collect_pipeline_inner(&p.inner, cwd, root, info)?,
        Sequence::BooleanList(b) => {
            let before = info.sim_cwd.clone();
            match b.op {
                parser::BooleanListOperator::And => {
                    collect_sequence_inner(&b.current, cwd, root, info, false)?;
                    collect_sequence_inner(&b.next, cwd, root, info, may_continue_on_fail)?;
                    if may_continue_on_fail && info.sim_cwd != before {
                        info.sim_cwd = None;
                    }
                }
                parser::BooleanListOperator::Or => {
                    collect_sequence_inner(&b.current, cwd, root, info, true)?;
                    if info.sim_cwd != before {
                        info.sim_cwd = None;
                    }
                    collect_sequence_inner(&b.next, cwd, root, info, may_continue_on_fail)?;
                    if info.sim_cwd != before {
                        info.sim_cwd = None;
                    }
                }
            }
        }
    }
    Ok(())
}

fn collect_pipeline_inner(
    inner: &PipelineInner,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
) -> Result<(), String> {
    match inner {
        PipelineInner::Command(c) => {
            check_redirect_within_root(&c.redirect, info.sim_cwd.as_deref(), root)?;
            record_output_redirect(&c.redirect, info);
            if let CommandInner::Simple(s) = &c.inner {
                let first_lower = s
                    .args
                    .first()
                    .and_then(literal_word_text)
                    .map(|v| v.to_ascii_lowercase());
                if first_lower.as_deref() == Some("fetch") {
                    info.has_unpiped_fetch = true;
                }
            }
            collect_command(&c.inner, cwd, root, info)?;
        }
        PipelineInner::PipeSequence(ps) => {
            let saved_cwd = info.sim_cwd.clone();
            check_redirect_within_root(&ps.current.redirect, saved_cwd.as_deref(), root)?;
            record_output_redirect(&ps.current.redirect, info);
            if let CommandInner::Simple(s) = &ps.current.inner {
                let first_lower = s
                    .args
                    .first()
                    .and_then(literal_word_text)
                    .map(|v| v.to_ascii_lowercase());
                if first_lower.as_deref() == Some("fetch") {
                    let arg_key: Vec<String> = s
                        .args
                        .iter()
                        .skip(1)
                        .filter_map(literal_word_text)
                        .collect();
                    let head_limit = parse_head_limit_from_pipeline(&ps.next);
                    info.fetch_pipes.push((arg_key, true, head_limit));
                }
            }
            collect_command(&ps.current.inner, cwd, root, info)?;
            info.sim_cwd = saved_cwd.clone();
            collect_pipeline_inner(&ps.next, cwd, root, info)?;
            info.sim_cwd = saved_cwd;
        }
    }
    Ok(())
}

fn collect_command(
    inner: &CommandInner,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
) -> Result<(), String> {
    match inner {
        CommandInner::Simple(simple) => {
            for ev in &simple.env_vars {
                if root.is_some() && ev.name.eq_ignore_ascii_case("PWD") {
                    return Err(
                        "[blocked by --root: direct PWD assignment is not allowed under --root]"
                            .to_string(),
                    );
                }
                if let Some(r) = root {
                    check_word_globs_within_root(&ev.value, info.sim_cwd.as_deref(), r, false)?;
                }
                collect_word_subcommands(&ev.value, cwd, root, info)?;
            }
            for (idx, w) in simple.args.iter().enumerate() {
                if let Some(r) = root {
                    check_word_globs_within_root(w, info.sim_cwd.as_deref(), r, idx == 0)?;
                }
                collect_word_subcommands(w, cwd, root, info)?;
            }
            if let Some(first) = simple.args.first() {
                if let Some(name) = literal_word_text(first) {
                    if is_builtin_name(&name) {
                        let lower = name.to_ascii_lowercase();
                        info.used_builtins.insert(lower.clone());
                        if is_control_flow_builtin(&lower, root.is_some()) {
                            info.has_builtin = true;
                        }
                        if name != lower {
                            info.builtin_aliases.insert(name.clone());
                        }
                        if root.is_some() && lower == "export" {
                            for arg_w in simple.args.iter().skip(1) {
                                if let Some(raw) = literal_word_text(arg_w) {
                                    let var_name = raw.split('=').next().unwrap_or("");
                                    if var_name.eq_ignore_ascii_case("PWD") {
                                        return Err(
                                            "[blocked by --root: cannot export PWD under --root]"
                                                .to_string(),
                                        );
                                    }
                                } else {
                                    info.sim_cwd = None;
                                }
                            }
                        } else if lower == "cd" {
                            if simple.args.len() == 1 {
                                info.sim_cwd = root.map(|r| r.to_path_buf());
                            } else if simple.args.len() == 2 {
                                if let Some(raw) = literal_argv_word(&simple.args[1]) {
                                    let p = normalize_windows_path(&raw);
                                    let is_drive_relative = matches!(
                                        p.components().next(),
                                        Some(std::path::Component::Prefix(_))
                                    ) && !p.has_root();
                                    if raw == "-" || is_drive_relative {
                                        info.sim_cwd = None;
                                    } else if let Some(ref cur) = info.sim_cwd {
                                        let cand = resolve_arg_path(cur, &raw);
                                        if let Some(r) = root {
                                            if let Ok(ok_dir) = check_path_within_root_access(
                                                r,
                                                &cand,
                                                PathAccess::Read,
                                            ) {
                                                if ok_dir.is_dir() {
                                                    info.sim_cwd = canonicalize_clean(&ok_dir).ok();
                                                } else {
                                                    info.sim_cwd = None;
                                                }
                                            } else {
                                                info.sim_cwd = None;
                                            }
                                        } else {
                                            let next = if cand.is_dir() {
                                                canonicalize_clean(&cand).unwrap_or_else(|_| {
                                                    std::path::absolute(&cand)
                                                        .map(|abs| {
                                                            normalize_lexical_components(&abs)
                                                        })
                                                        .unwrap_or_else(|_| {
                                                            normalize_lexical_components(&cand)
                                                        })
                                                })
                                            } else {
                                                std::path::absolute(&cand)
                                                    .map(|abs| normalize_lexical_components(&abs))
                                                    .unwrap_or_else(|_| {
                                                        normalize_lexical_components(&cand)
                                                    })
                                            };
                                            info.sim_cwd = Some(next);
                                        }
                                    }
                                } else {
                                    info.sim_cwd = None;
                                }
                            } else {
                                info.sim_cwd = None;
                            }
                        }
                    } else if name == PARAM_EXEC_INTERNAL {
                        info.has_dynamic_command = true;
                    } else if name != ARITH_EXEC_INTERNAL
                        && !info.externals.contains(&name)
                    {
                        info.externals.push(name);
                    }
                } else {
                    info.has_dynamic_command = true;
                    info.sim_cwd = None;
                }
            }
        }
        CommandInner::Subshell(sub) => {
            let saved_cwd = info.sim_cwd.clone();
            collect_ast_commands_inner(sub, cwd, root, info, false)?;
            info.sim_cwd = saved_cwd;
        }
    }
    Ok(())
}

fn collect_word_parts_subcommands(
    parts: &[WordPart],
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
) -> Result<(), String> {
    for part in parts {
        match part {
            WordPart::Command(sub) => {
                let saved_cwd = info.sim_cwd.clone();
                info.subst_depth += 1;
                let res = collect_ast_commands_inner(sub, cwd, root, info, false);
                info.subst_depth -= 1;
                info.sim_cwd = saved_cwd;
                res?;
            }
            WordPart::Quoted(inner) => {
                collect_word_parts_subcommands(inner, cwd, root, info)?;
            }
            WordPart::Brace(words) => {
                for w in words {
                    collect_word_subcommands(w, cwd, root, info)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_word_subcommands(
    word: &parser::Word,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
) -> Result<(), String> {
    collect_word_parts_subcommands(word.parts(), cwd, root, info)
}

/// `deno_task_shell` uppercases variable names on read (`get_var`) and `export`,
/// whereas `Sequence::ShellVar` stores them verbatim. Uppercasing assignment names
/// keeps `$name` expansion consistent on Windows.
pub(super) fn uppercase_var_names(list: &mut SequentialList) {
    for item in &mut list.items {
        uppercase_sequence(&mut item.sequence);
    }
}

fn uppercase_sequence(seq: &mut Sequence) {
    match seq {
        Sequence::ShellVar(ev) => ev.name.make_ascii_uppercase(),
        Sequence::Pipeline(p) => uppercase_pipeline(&mut p.inner),
        Sequence::BooleanList(b) => {
            uppercase_sequence(&mut b.current);
            uppercase_sequence(&mut b.next);
        }
    }
}

fn uppercase_pipeline(inner: &mut PipelineInner) {
    match inner {
        PipelineInner::Command(c) => {
            if let CommandInner::Subshell(sub) = &mut c.inner {
                uppercase_var_names(sub);
            }
        }
        PipelineInner::PipeSequence(ps) => {
            if let CommandInner::Subshell(sub) = &mut ps.current.inner {
                uppercase_var_names(sub);
            }
            uppercase_pipeline(&mut ps.next);
        }
    }
}

fn list_has_lowercase_shell_var(list: &SequentialList) -> bool {
    list.items.iter().any(|item| seq_has_lowercase_shell_var(&item.sequence))
}

fn seq_has_lowercase_shell_var(seq: &Sequence) -> bool {
    match seq {
        Sequence::ShellVar(ev) => ev.name.bytes().any(|b| b.is_ascii_lowercase()),
        Sequence::Pipeline(p) => pipeline_has_lowercase_shell_var(&p.inner),
        Sequence::BooleanList(b) => {
            seq_has_lowercase_shell_var(&b.current) || seq_has_lowercase_shell_var(&b.next)
        }
    }
}

fn pipeline_has_lowercase_shell_var(inner: &PipelineInner) -> bool {
    match inner {
        PipelineInner::Command(c) => match &c.inner {
            CommandInner::Subshell(sub) => list_has_lowercase_shell_var(sub),
            CommandInner::Simple(_) => false,
        },
        PipelineInner::PipeSequence(ps) => {
            let cur = match &ps.current.inner {
                CommandInner::Subshell(sub) => list_has_lowercase_shell_var(sub),
                CommandInner::Simple(_) => false,
            };
            cur || pipeline_has_lowercase_shell_var(&ps.next)
        }
    }
}

#[derive(Clone)]
pub(super) enum RewriteEntry {
    SetVar(parser::EnvVar),
    ExecCmd {
        command: parser::SimpleCommand,
        redirect: Option<parser::Redirect>,
    },
}

#[derive(Clone, Default)]
pub(super) struct RewriteTable {
    entries: std::sync::Arc<parking_lot::Mutex<Vec<RewriteEntry>>>,
}

impl RewriteTable {
    pub(super) fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }

    pub(super) fn get(&self, idx: usize) -> Option<RewriteEntry> {
        self.entries.lock().get(idx).cloned()
    }

    fn push(&self, entry: RewriteEntry) -> usize {
        let mut guard = self.entries.lock();
        let idx = guard.len();
        guard.push(entry);
        idx
    }
}

pub(super) fn is_param_subst_list(list: &SequentialList) -> Option<&str> {
    let [item] = list.items.as_slice() else {
        return None;
    };
    if item.is_async {
        return None;
    }
    let Sequence::Pipeline(p) = &item.sequence else {
        return None;
    };
    if p.negated {
        return None;
    }
    let PipelineInner::Command(c) = &p.inner else {
        return None;
    };
    if c.redirect.is_some() {
        return None;
    }
    let CommandInner::Simple(s) = &c.inner else {
        return None;
    };
    if !s.env_vars.is_empty() || s.args.len() != 2 {
        return None;
    }
    if literal_word_text(&s.args[0]).as_deref() != Some(PARAM_EXEC_INTERNAL) {
        return None;
    }
    let [WordPart::Text(hex)] = s.args[1].parts().as_slice() else {
        return None;
    };
    Some(hex.as_str())
}

fn parts_contain_expansion(parts: &[WordPart]) -> bool {
    parts.iter().any(|p| match p {
        WordPart::Variable(_) | WordPart::Command(_) => true,
        WordPart::Quoted(inner) => parts_contain_expansion(inner),
        WordPart::Brace(words) => words.iter().any(|w| parts_contain_expansion(w.parts())),
        _ => false,
    })
}

fn parts_have_nested_bash_rewrite(parts: &[WordPart]) -> bool {
    parts.iter().any(|p| match p {
        WordPart::Command(sub) => list_needs_bash_rewrite(sub) || list_has_lowercase_shell_var(sub),
        WordPart::Quoted(inner) => parts_have_nested_bash_rewrite(inner),
        WordPart::Brace(words) => words
            .iter()
            .any(|w| parts_have_nested_bash_rewrite(w.parts())),
        _ => false,
    })
}

fn text_has_dot_glob(s: &str) -> bool {
    s.split(['/', '\\']).any(|seg| {
        seg.starts_with('.') && seg.chars().any(|c| matches!(c, '?' | '*' | '['))
    })
}

fn word_needs_bash_eval(w: &parser::Word) -> bool {
    w.parts().iter().any(|p| match p {
        WordPart::Text(s) => text_has_dot_glob(s),
        WordPart::Quoted(inner) => parts_contain_expansion(inner),
        WordPart::Command(sub) => {
            is_param_subst_list(sub).is_some()
                || list_needs_bash_rewrite(sub)
                || list_has_lowercase_shell_var(sub)
        }
        WordPart::Brace(words) => words.iter().any(word_needs_bash_eval),
        _ => false,
    }) || parts_have_nested_bash_rewrite(w.parts())
}

fn word_needs_assign_eval(w: &parser::Word) -> bool {
    parts_contain_expansion(w.parts())
}

fn redirect_needs_bash_eval(redir: &parser::Redirect) -> bool {
    if let IoFile::Word(w) = &redir.io_file {
        if word_needs_bash_eval(w) || word_needs_assign_eval(w) {
            return true;
        }
        if matches!(redir.op, parser::RedirectOp::Output(_)) {
            let is_null = match w.parts().as_slice() {
                [parser::WordPart::Text(s)] => {
                    s == "/dev/null" || s.eq_ignore_ascii_case("NUL")
                }
                _ => false,
            };
            return !is_null;
        }
    }
    false
}

fn list_needs_bash_rewrite(list: &SequentialList) -> bool {
    list.items.iter().any(|item| seq_needs_bash_rewrite(&item.sequence))
}

fn seq_needs_bash_rewrite(seq: &Sequence) -> bool {
    match seq {
        Sequence::ShellVar(ev) => word_needs_assign_eval(&ev.value),
        Sequence::Pipeline(p) => pipeline_needs_bash_rewrite(&p.inner),
        Sequence::BooleanList(b) => {
            seq_needs_bash_rewrite(&b.current) || seq_needs_bash_rewrite(&b.next)
        }
    }
}

fn pipeline_needs_bash_rewrite(inner: &PipelineInner) -> bool {
    match inner {
        PipelineInner::Command(c) => cmd_needs_bash_rewrite(c),
        PipelineInner::PipeSequence(ps) => {
            cmd_needs_bash_rewrite(&ps.current) || pipeline_needs_bash_rewrite(&ps.next)
        }
    }
}

fn cmd_needs_bash_rewrite(cmd: &parser::Command) -> bool {
    if cmd.redirect.as_ref().is_some_and(redirect_needs_bash_eval) {
        return true;
    }
    match &cmd.inner {
        CommandInner::Simple(s) => {
            s.args.iter().any(word_needs_bash_eval)
                || s.env_vars.iter().any(|ev| word_needs_assign_eval(&ev.value))
        }
        CommandInner::Subshell(sub) => list_needs_bash_rewrite(sub),
    }
}

pub(super) fn rewrite_shell_words(list: &mut SequentialList) -> RewriteTable {
    let table = RewriteTable::default();
    rewrite_shell_words_into(list, &table);
    table
}

pub(super) fn rewrite_shell_words_into(list: &mut SequentialList, table: &RewriteTable) {
    for item in &mut list.items {
        rewrite_words_sequence(&mut item.sequence, table);
    }
}

fn rewrite_words_sequence(seq: &mut Sequence, table: &RewriteTable) {
    match seq {
        Sequence::ShellVar(ev) => {
            if word_needs_assign_eval(&ev.value) {
                let idx = table.push(RewriteEntry::SetVar(ev.clone()));
                *seq = parser::SimpleCommand {
                    env_vars: Vec::new(),
                    args: vec![
                        parser::Word::new_word(WORD_SETVAR_INTERNAL),
                        parser::Word::new_word(&idx.to_string()),
                    ],
                }
                .into();
            }
        }
        Sequence::Pipeline(p) => rewrite_words_pipeline(&mut p.inner, table),
        Sequence::BooleanList(b) => {
            rewrite_words_sequence(&mut b.current, table);
            rewrite_words_sequence(&mut b.next, table);
        }
    }
}

fn rewrite_words_pipeline(inner: &mut PipelineInner, table: &RewriteTable) {
    match inner {
        PipelineInner::Command(c) => rewrite_words_command(c, table),
        PipelineInner::PipeSequence(ps) => {
            rewrite_words_command(&mut ps.current, table);
            rewrite_words_pipeline(&mut ps.next, table);
        }
    }
}

fn rewrite_words_command(cmd: &mut parser::Command, table: &RewriteTable) {
    match &mut cmd.inner {
        CommandInner::Simple(simple) => {
            let redir_needs = cmd.redirect.as_ref().is_some_and(redirect_needs_bash_eval);
            let cmd_needs = simple.args.iter().any(word_needs_bash_eval)
                || simple.env_vars.iter().any(|ev| word_needs_assign_eval(&ev.value))
                || redir_needs;
            if cmd_needs {
                let saved_redir = if redir_needs {
                    cmd.redirect.take()
                } else {
                    None
                };
                let idx = table.push(RewriteEntry::ExecCmd {
                    command: simple.clone(),
                    redirect: saved_redir,
                });
                simple.env_vars.clear();
                simple.args = vec![
                    parser::Word::new_word(WORD_EXEC_INTERNAL),
                    parser::Word::new_word(&idx.to_string()),
                ];
            }
        }
        CommandInner::Subshell(sub) => {
            rewrite_shell_words_into(sub, table);
        }
    }
}

pub(super) fn rewrite_dynamic_commands(list: &mut SequentialList) {
    for item in &mut list.items {
        rewrite_dyn_sequence(&mut item.sequence);
    }
}

fn rewrite_dyn_sequence(seq: &mut Sequence) {
    match seq {
        Sequence::ShellVar(_) => {}
        Sequence::Pipeline(p) => rewrite_dyn_pipeline(&mut p.inner),
        Sequence::BooleanList(b) => {
            rewrite_dyn_sequence(&mut b.current);
            rewrite_dyn_sequence(&mut b.next);
        }
    }
}

fn rewrite_dyn_pipeline(inner: &mut PipelineInner) {
    match inner {
        PipelineInner::Command(c) => rewrite_dyn_command(&mut c.inner),
        PipelineInner::PipeSequence(ps) => {
            rewrite_dyn_command(&mut ps.current.inner);
            rewrite_dyn_pipeline(&mut ps.next);
        }
    }
}

fn rewrite_dyn_command(inner: &mut CommandInner) {
    match inner {
        CommandInner::Simple(simple) => {
            if let Some(first) = simple.args.first() {
                if literal_word_text(first).is_none() {
                    simple.args.insert(0, parser::Word::new_word(DYN_EXEC_INTERNAL));
                }
            }
        }
        CommandInner::Subshell(sub) => rewrite_dynamic_commands(sub),
    }
}

pub(super) fn literal_word_text(word: &parser::Word) -> Option<String> {
    let mut s = String::new();
    for part in word.parts() {
        match part {
            WordPart::Text(t) => s.push_str(t),
            WordPart::Quoted(inner) => {
                for p in inner {
                    if let WordPart::Text(t) = p {
                        s.push_str(t);
                    } else {
                        return None;
                    }
                }
            }
            _ => return None,
        }
    }
    Some(s)
}

pub(super) fn literal_argv_word(word: &parser::Word) -> Option<String> {
    let mut out = String::new();
    for part in word.parts() {
        match part {
            WordPart::Text(t) if !t.bytes().any(|b| matches!(b, b'*' | b'?' | b'[')) => {
                out.push_str(t)
            }
            WordPart::Quoted(inner) => {
                for p in inner {
                    if let WordPart::Text(t) = p {
                        out.push_str(t);
                    } else {
                        return None;
                    }
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

pub(super) fn literal_simple_command(list: &SequentialList) -> Option<(String, Vec<String>)> {
    let [item] = list.items.as_slice() else {
        return None;
    };
    if item.is_async {
        return None;
    }
    let Sequence::Pipeline(p) = &item.sequence else {
        return None;
    };
    if p.negated {
        return None;
    }
    let PipelineInner::Command(c) = &p.inner else {
        return None;
    };
    if c.redirect.is_some() {
        return None;
    }
    let CommandInner::Simple(s) = &c.inner else {
        return None;
    };
    if !s.env_vars.is_empty() || s.args.is_empty() {
        return None;
    }
    let mut args = Vec::with_capacity(s.args.len());
    for w in &s.args {
        args.push(literal_argv_word(w)?);
    }
    Some((args.remove(0), args))
}
