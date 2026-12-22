use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use std::os::windows::io::OwnedHandle as OwnedHandleStd;

use deno_task_shell::ShellPipeReader;
use grep_matcher::{Captures as _, Matcher as _};

use crate::args::{ParseOptions, PosixArgParser};
use crate::builtins_text::{run_printf_sync, COMPACT_SPECS, CUT_SPECS, FOLD_SPECS, NL_SPECS};
use crate::encoding::ICONV_SPECS;
use crate::hash_ops::HASH_FLAGS;
use crate::runner_win::{self, ChildHooks, ChildMode, ManagedChild, OwnedHandle, PipeSink};
use crate::workspace_cache;

use super::exec::{
    append_capture_truncation_notice, check_unsupported_flag_for_fallback, decode_top_level_stdout,
    format_echo_output_bytes, is_builtin_name, is_builtin_opted_out_name, is_readonly_external,
    lookup_env_ci, note_nested_truncation, parse_sleep_duration, pipe_has_input_or_eof,
    real_program, refuse_program_outside_root, run_leaf_for_plan,
    test_binary, test_unary,
    LeafChunkCb, LeafStdin,
};
use super::fence::{
    canonicalize_clean, is_null_device, is_std_stream_device, resolve_safe_write_target,
    DirTargetPolicy, ExecCtx, NullDevicePolicy, PathAccess, ResolvedWriteTarget,
};
use super::fs_ops::{CAT_FLAGS, HEAD_TAIL_FLAGS, WC_FLAGS};
use super::preprocess::{
    check_output_redirect_target_safe, eval_arith_in, find_backtick_close, ArithScope,
    to_native_env_value, to_native_program_arg, unescape_backtick_body, WordRoles,
};
use super::route_win::{self, Dialect};
use super::search::{GREP_FLAGS, RG_FLAGS};
use super::text_ops::{
    run_diff_with_virtual_bytes, sed_script_error, DiffVirtualArg, DIFF_FLAGS, RUN_TIME_ARG, SED_FLAGS,
    SORT_FLAGS, UNIQ_FLAGS,
};
use super::{ExecStats, OutputTap, RunOutput};
use crate::session::Stream;

const MAX_CALL_DEPTH: usize = 32;
const MAX_PARSE_DEPTH: usize = 32;
const MAX_WORD_CHARS: usize = 32_000_000;
const MAX_LOOP_ITERS: usize = 100_000;
const MAX_PROC_SUB_BYTES: usize = 2 * 1024 * 1024;
const MAX_ARITH_DEPTH: usize = 64;
const RUNTIME_ARITH_ERR_PREFIX: &str = "__FASTSH_RUNTIME_ARITH__:";

/// Callback invoked whenever a live session emits stdout (`is_stderr = false`) or stderr (`true`).
pub(crate) type LiveOutputFn = Arc<dyn Fn(&[u8], bool) + Send + Sync>;

/// Shared state for streaming output & cancelling active child jobs in `session` mode.
#[derive(Clone)]
pub(crate) struct SessionRuntime {
    pub live_sink: LiveOutputFn,
    pub active_jobs: Arc<Mutex<Vec<Arc<OwnedHandle>>>>,
    pub shutdown_event: Arc<OwnedHandle>,
}

/// Fast single-pass scan deciding whether `cmd` runs on the native POSIX evaluator (`plan.rs`)
/// rather than the simple literal fast path (`try_direct_*`) or legacy async `&` engine.
/// Any command with standalone background `&` outside quotes/heredocs stays on `deno_task_shell`;
/// all synchronous commands with compound syntax, redirections, assignments, or nested
/// substitutions containing them run on `plan.rs` so plain and wrapped forms share identical
/// POSIX semantics and file-safety guards.
pub(crate) fn needs_compound_plan(cmd: &str) -> bool {
    let lowered = lower_dollar_quotes(cmd);
    let (need_plan, has_bg_amp) = scan_plan_dispatch(&lowered, 0);
    let need_plan = need_plan || matches!(lowered, std::borrow::Cow::Owned(_));
    need_plan && !has_bg_amp
}

/// Whether `cmd` starts a background job with a standalone `&`, which the evaluator refuses.
pub(crate) fn has_background_job(cmd: &str) -> bool {
    scan_plan_dispatch(&lower_dollar_quotes(cmd), 0).1
}

/// Whether a script with background jobs also uses syntax that only a full shell has.
pub(crate) fn background_script_is_compound(cmd: &str) -> bool {
    let tokens = rewrite_backticks(cmd).and_then(|src| tokenize_script(&src));
    let Ok(mut tokens) = tokens else {
        return true;
    };
    for tok in &mut tokens {
        if matches!(tok, Token::Amp) {
            *tok = Token::Semi;
        }
    }
    let mut parser = Parser::new(tokens);
    let Ok(stmts) = parser.parse_list_until(&[], false, false) else {
        return true;
    };
    if parser.peek().is_some() || !stmts.iter().all(is_plain_stmt) {
        return true;
    }
    // In cmd.exe `&` only separates commands. `decide_route` gives such a script to cmd.
    let env = runner_win::cached_process_env();
    let mut check = Preflight::new(&env, Path::new("."));
    check.stmts(&stmts);
    (!check.missing.is_empty() || may_be_for_windows(&stmts)) && route_win::classify(cmd).is_some()
}

fn is_plain_stmt(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Simple(cmd) => {
            let first = cmd.items.iter().find_map(|item| match item {
                SimpleItem::Word(w) if split_scalar_or_indexed_assign(w).is_none() => Some(w),
                _ => None,
            });
            let is_plain_item = |item: &SimpleItem| matches!(item, SimpleItem::Word(_));
            !first.is_some_and(|w| {
                w == "wait"
                    || w == "timeout"
                    || UNSUPPORTED_COMMANDS.contains(&w.as_str())
                    || w == "trap"
            }) && cmd.items.iter().all(is_plain_item)
        }
        Stmt::AndOr { first, rest } => {
            is_plain_stmt(first) && rest.iter().all(|(_, stmt)| is_plain_stmt(stmt))
        }
        Stmt::Pipeline { stages, .. } => stages.iter().all(is_plain_stmt),
        Stmt::Subshell(body) => body.iter().all(is_plain_stmt),
        Stmt::Redirected { stmt, .. } => is_plain_stmt(stmt),
        _ => false,
    }
}

/// Returns `(need_plan, has_standalone_bg_amp)` while properly respecting single/double quotes,
/// nested `$(...)` / `${...}` substitutions, and heredoc bodies (so literal `&` inside quotes
/// or heredoc bodies never falsely triggers the async `&` fallback).
fn scan_plan_dispatch(cmd: &str, depth: usize) -> (bool, bool) {
    if depth > MAX_PARSE_DEPTH {
        return (true, false);
    }
    let bytes = cmd.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut cmd_pos = true;
    let mut expect_in_word = false;
    let mut need_plan = false;
    let mut pending_hd: Vec<(String, bool)> = Vec::new();

    while i < len {
        let b = bytes[i];
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_dq = false;
                i += 1;
                continue;
            }
            if bytes[i..].starts_with(b"$((") {
                if let Ok(end) = scan_arith_end(cmd, i + 3) {
                    i = end;
                    continue;
                }
            }
            if bytes[i..].starts_with(b"$(") {
                if let Ok((inner, end)) = scan_paren_body(cmd, i + 2) {
                    let (sub_need, sub_bg) = scan_plan_dispatch(&inner, depth + 1);
                    if sub_bg {
                        return (false, true);
                    }
                    if sub_need {
                        need_plan = true;
                    }
                    i = end;
                    continue;
                }
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                if let Some(end) = find_brace_close(cmd, i + 2) {
                    let inner = &cmd[i + 2..end];
                    if param_needs_plan(inner) {
                        need_plan = true;
                    }
                    if inner.contains("$(") {
                        let (sub_need, sub_bg) = scan_plan_dispatch(inner, depth + 1);
                        if sub_bg {
                            return (false, true);
                        }
                        if sub_need {
                            need_plan = true;
                        }
                    }
                    i = end + 1;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        // Comment outside quotes (`{` is a reserved word, never a comment delimiter: `{#foo}` is a word)
        if b == b'#'
            && (i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'('
                ))
        {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if b == b'\\' && i + 1 < len {
            i += 2;
            cmd_pos = false;
            continue;
        }
        if b == b'\'' {
            in_sq = true;
            cmd_pos = false;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = true;
            cmd_pos = false;
            i += 1;
            continue;
        }
        if matches!(b, b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'\n' {
            cmd_pos = true;
            expect_in_word = false;
            i += 1;
            // Skip queued heredoc bodies so literal `&` or keywords inside heredoc text
            // are never mistaken for shell operators.
            for (delim, strip_tabs) in pending_hd.drain(..) {
                match consume_heredoc_body(cmd, i, &delim, strip_tabs) {
                    Ok((_, next_i)) => i = next_i,
                    Err(_) => return (true, false),
                }
            }
            continue;
        }
        if b == b';' {
            cmd_pos = true;
            expect_in_word = false;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"&&") || bytes[i..].starts_with(b"||") {
            cmd_pos = true;
            expect_in_word = false;
            i += 2;
            continue;
        }
        if bytes[i..].starts_with(b"&>>") {
            need_plan = true;
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"&>") {
            need_plan = true;
            i += 2;
            continue;
        }
        if b == b'&' {
            // Standalone background `&` job: stay on deno_task_shell async executor.
            return (false, true);
        }
        if b == b'|' {
            cmd_pos = true;
            expect_in_word = false;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"$((") {
            if let Ok(end) = scan_arith_end(cmd, i + 3) {
                i = end;
                cmd_pos = false;
                continue;
            }
        }
        if bytes[i..].starts_with(b"$(") {
            if let Ok((inner, end)) = scan_paren_body(cmd, i + 2) {
                let (sub_need, sub_bg) = scan_plan_dispatch(&inner, depth + 1);
                if sub_bg {
                    return (false, true);
                }
                if sub_need {
                    need_plan = true;
                }
                i = end;
                cmd_pos = false;
                continue;
            }
        }
        if bytes[i..].starts_with(b"<<<") {
            need_plan = true;
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"<<") {
            need_plan = true;
            i += 2;
            let strip_tabs = if bytes.get(i) == Some(&b'-') {
                i += 1;
                true
            } else {
                false
            };
            while i < len && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i < len && bytes[i] != b'\n' {
                if let Ok(raw_delim) = scan_word(cmd, &mut i, false) {
                    let (delim, _) = unquote_heredoc_delim(&raw_delim);
                    if !delim.is_empty() {
                        pending_hd.push((delim, strip_tabs));
                    }
                }
            }
            continue;
        }
        if bytes[i..].starts_with(b"<(") {
            need_plan = true;
            if let Ok((_, end)) = scan_paren_body(cmd, i + 2) {
                i = end;
                continue;
            }
            i += 2;
            continue;
        }
        if bytes[i..].starts_with(b"<&")
            || bytes[i..].starts_with(b">>")
            || bytes[i..].starts_with(b">&")
        {
            need_plan = true;
            i += 2;
            continue;
        }
        if b == b'<' || b == b'>' {
            need_plan = true;
            i += 1;
            continue;
        }
        if cmd_pos && bytes[i..].starts_with(b"((") {
            need_plan = true;
        }
        if b == b'(' || b == b'{' {
            cmd_pos = true;
            i += 1;
            continue;
        }
        if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
            if let Some(end) = find_brace_close(cmd, i + 2) {
                let inner = &cmd[i + 2..end];
                if param_needs_plan(inner) {
                    need_plan = true;
                }
                if inner.contains("$(") {
                    let (sub_need, sub_bg) = scan_plan_dispatch(inner, depth + 1);
                    if sub_bg {
                        return (false, true);
                    }
                    if sub_need {
                        need_plan = true;
                    }
                }
                i = end + 1;
                cmd_pos = false;
                continue;
            }
            cmd_pos = false;
            i += 2;
            continue;
        }

        // Scan bare token
        let tok_start = i;
        while i < len {
            let c = bytes[i];
            if matches!(
                c,
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'<' | b'>' | b'(' | b')' | b'\'' | b'"'
            ) {
                break;
            }
            if c == b'\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if bytes[i..].starts_with(b"$((") {
                if let Ok(end) = scan_arith_end(cmd, i + 3) {
                    i = end;
                    continue;
                }
            }
            if bytes[i..].starts_with(b"$(") {
                if let Ok((inner, end)) = scan_paren_body(cmd, i + 2) {
                    let (sub_need, sub_bg) = scan_plan_dispatch(&inner, depth + 1);
                    if sub_bg {
                        return (false, true);
                    }
                    if sub_need {
                        need_plan = true;
                    }
                    i = end;
                    continue;
                }
            }
            if c == b'$' && bytes.get(i + 1) == Some(&b'{') {
                if let Some(end) = find_brace_close(cmd, i + 2) {
                    let inner = &cmd[i + 2..end];
                    if param_needs_plan(inner) {
                        need_plan = true;
                    }
                    if inner.contains("$(") {
                        let (sub_need, sub_bg) = scan_plan_dispatch(inner, depth + 1);
                        if sub_bg {
                            return (false, true);
                        }
                        if sub_need {
                            need_plan = true;
                        }
                    }
                    i = end + 1;
                    continue;
                }
            }
            i += 1;
        }
        let tok = &cmd[tok_start..i];
        if tok.is_empty() {
            i += 1;
            continue;
        }

        if cmd_pos {
            if matches!(
                tok,
                "for"
                    | "if"
                    | "while"
                    | "until"
                    | "case"
                    | "function"
                    | "read"
                    | "break"
                    | "continue"
                    | "return"
                    | "export"
                    | "unset"
                    | "UNSET"
                    | "set"
                    | "shift"
                    | "local"
                    | "declare"
                    | "typeset"
                    | "readonly"
                    | "let"
                    | "eval"
                    | "source"
                    | "."
                    | "command"
                    | "builtin"
                    | "type"
                    | "trap"
                    | "shopt"
                    | "exec"
                    | "mapfile"
                    | "readarray"
                    | "pushd"
                    | "popd"
                    | "getopts"
                    | "select"
                    | "[["
                    | "timeout"
            ) {
                need_plan = true;
            }
            // Function definition `name() ...`
            if is_valid_ident(tok) && bytes[i..].starts_with(b"()") {
                need_plan = true;
            }
            // Any shell assignment (`VAR=val`, `name=(...)`, `a[i]=val`) in command position
            if let Some(eq) = tok.find('=') {
                let lhs = &tok[..eq];
                if is_valid_ident(lhs) || (lhs.contains('[') && lhs.ends_with(']')) {
                    need_plan = true;
                    // Pure `VAR=val` prefix stays in command position for following command
                    continue;
                }
            }
            if tok == "!" {
                continue;
            }
            cmd_pos = false;
            expect_in_word = false;
        } else if expect_in_word && tok == "in" {
            expect_in_word = false;
        }
    }
    (need_plan, false)
}

/// Anything beyond a plain `${name}`: only the evaluator implements the operators.
fn param_needs_plan(inner: &str) -> bool {
    !is_valid_ident(inner)
}

fn find_brace_close(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 1usize;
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
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i..].starts_with(b"$((") {
                if let Ok(end) = scan_arith_end(s, i + 3) {
                    i = end;
                    continue;
                }
            }
            if bytes[i..].starts_with(b"$(") {
                if let Ok((_, end)) = scan_paren_body(s, i + 2) {
                    i = end;
                    continue;
                }
            }
            if bytes[i..].starts_with(b"${") {
                if let Some(end) = find_brace_close(s, i + 2) {
                    i = end + 1;
                    continue;
                }
            }
            if b == b'"' {
                in_dq = false;
            }
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"$((") {
            if let Ok(end) = scan_arith_end(s, i + 3) {
                i = end;
                continue;
            }
        }
        if bytes[i..].starts_with(b"$(") {
            if let Ok((_, end)) = scan_paren_body(s, i + 2) {
                i = end;
                continue;
            }
        }
        if bytes[i..].starts_with(b"${") {
            depth += 1;
            i += 2;
            continue;
        }
        match b {
            b'\\' if i + 1 < bytes.len() => i += 2,
            b'\'' => {
                in_sq = true;
                i += 1;
            }
            b'"' => {
                in_dq = true;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn is_valid_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

// ============================================================================
// Tokenizer (with FIFO Heredoc Capture) & AST
// ============================================================================

#[derive(Clone, Debug)]
struct HeredocData {
    body: String,
    quoted: bool,
}

#[derive(Clone, Debug)]
enum Token {
    Word(String),
    Semi,
    DoubleSemi,
    Newline,
    Pipe,
    AndIf,
    OrIf,
    LParen,
    RParen,
    Amp,
    Heredoc(HeredocData),
    HereString(String),
    ProcSub(String),
    /// `|&`: a pipe that also carries stderr.
    PipeBoth,
    /// The words of a `[[ ... ]]` command, without the brackets.
    Cond(Vec<CondTok>),
    /// The text between `((` and `))`.
    Arith(String),
}

#[derive(Clone, Debug, PartialEq)]
enum CondTok {
    Word(String),
    And,
    Or,
    Not,
    LParen,
    RParen,
}

/// Whether the next token starts a command, where `[[` and `((` have their special meaning.
fn at_command_position(tokens: &[Token]) -> bool {
    match tokens.last() {
        None => true,
        Some(Token::Word(w)) => matches!(
            w.as_str(),
            "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "!" | "{"
        ),
        Some(
            Token::Semi
            | Token::DoubleSemi
            | Token::Newline
            | Token::Pipe
            | Token::PipeBoth
            | Token::AndIf
            | Token::OrIf
            | Token::LParen
            | Token::RParen
            | Token::Amp,
        ) => true,
        _ => false,
    }
}

/// End of a `[[ ]]` operand. `whole` operands (patterns and regular expressions) may contain
/// `|`, `<`, `>` and balanced parentheses.
fn scan_cond_operand(src: &str, start: usize, whole: bool) -> Result<usize, String> {
    let bytes = src.as_bytes();
    let mut i = start;
    let mut parens = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'\\' => {
                i += 2;
                continue;
            }
            b'\'' => {
                i = memchr::memchr(b'\'', &bytes[i + 1..])
                    .map(|n| i + n + 2)
                    .ok_or_else(|| "shell parse error: unclosed single quote".to_string())?;
                continue;
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i = match bytes[i] {
                        b'\\' => i + 2,
                        b'$' if bytes[i..].starts_with(b"$(") => scan_paren_body(src, i + 2)?.1,
                        _ => i + 1,
                    };
                }
                if i >= bytes.len() {
                    return Err("shell parse error: unclosed double quote".to_string());
                }
                i += 1;
                continue;
            }
            b'$' if bytes[i..].starts_with(b"$((") => {
                i = scan_arith_end(src, i + 3)?;
                continue;
            }
            b'$' if bytes[i..].starts_with(b"$(") => {
                i = scan_paren_body(src, i + 2)?.1;
                continue;
            }
            b'$' if bytes[i..].starts_with(b"${") => {
                i = find_brace_close(src, i + 2)
                    .ok_or_else(|| "shell parse error: unclosed `${`".to_string())?
                    + 1;
                continue;
            }
            b' ' | b'\t' | b'\r' | b'\n' if parens == 0 => break,
            b';' | b'&' if parens == 0 => break,
            b'(' if whole => parens += 1,
            b')' if whole && parens > 0 => parens -= 1,
            b'(' | b')' => break,
            b'|' | b'<' | b'>' if !whole => break,
            b'|' if parens == 0 && bytes.get(i + 1) == Some(&b'|') => break,
            _ => {}
        }
        i += 1;
    }
    Ok(i.min(bytes.len()))
}

/// Scans the body of `[[ ... ]]` starting after `[[`; returns its tokens and the end offset.
fn scan_cond(src: &str, start: usize) -> Result<(Vec<CondTok>, usize), String> {
    let bytes = src.as_bytes();
    let mut toks: Vec<CondTok> = Vec::new();
    let mut i = start;
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() {
            return Err("shell parse error: `[[` without a closing `]]`".to_string());
        }
        let rest = &bytes[i..];
        let after_match_op = matches!(
            toks.last(),
            Some(CondTok::Word(w)) if matches!(w.as_str(), "=~" | "==" | "=" | "!=")
        ) && toks.len() >= 2
            && matches!(toks[toks.len() - 2], CondTok::Word(_));
        if !after_match_op {
            let fixed = if rest.starts_with(b"&&") {
                Some((CondTok::And, 2))
            } else if rest.starts_with(b"||") {
                Some((CondTok::Or, 2))
            } else if rest[0] == b'(' {
                Some((CondTok::LParen, 1))
            } else if rest[0] == b')' {
                Some((CondTok::RParen, 1))
            } else if rest[0] == b'<' || rest[0] == b'>' {
                Some((CondTok::Word((rest[0] as char).to_string()), 1))
            } else if rest[0] == b'!' && matches!(rest.get(1), Some(b' ' | b'\t' | b'(')) {
                Some((CondTok::Not, 1))
            } else {
                None
            };
            if let Some((tok, n)) = fixed {
                toks.push(tok);
                i += n;
                continue;
            }
        }
        let end = scan_cond_operand(src, i, after_match_op)?;
        if end == i {
            return Err("shell parse error: unexpected token inside `[[ ]]`".to_string());
        }
        let word = &src[i..end];
        i = end;
        if word == "]]" {
            return Ok((toks, i));
        }
        toks.push(CondTok::Word(word.to_string()));
    }
}

struct PendingHeredoc {
    tok_idx: usize,
    delim: String,
    quoted: bool,
    strip_tabs: bool,
}

fn tokenize_script(src: &str) -> Result<Vec<Token>, String> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens: Vec<Token> = Vec::new();
    let mut pending_hd: Vec<PendingHeredoc> = Vec::new();
    let mut after_fd_dup = false;

    while i < len {
        let b = bytes[i];
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\n' {
            after_fd_dup = false;
            tokens.push(Token::Newline);
            i += 1;
            // Capture any queued heredocs in FIFO order!
            for hd in pending_hd.drain(..) {
                let (body, next_i) = consume_heredoc_body(src, i, &hd.delim, hd.strip_tabs)?;
                i = next_i;
                if let Token::Heredoc(ref mut slot) = tokens[hd.tok_idx] {
                    slot.body = body;
                    slot.quoted = hd.quoted;
                }
            }
            continue;
        }
        // Comment
        if b == b'#' {
            after_fd_dup = false;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b";;") {
            after_fd_dup = false;
            tokens.push(Token::DoubleSemi);
            i += 2;
            continue;
        }
        if b == b';' {
            after_fd_dup = false;
            tokens.push(Token::Semi);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"&&") {
            after_fd_dup = false;
            tokens.push(Token::AndIf);
            i += 2;
            continue;
        }
        if bytes[i..].starts_with(b"||") {
            after_fd_dup = false;
            tokens.push(Token::OrIf);
            i += 2;
            continue;
        }
        if bytes[i..].starts_with(b"|&") {
            after_fd_dup = false;
            tokens.push(Token::PipeBoth);
            i += 2;
            continue;
        }
        if b == b'|' {
            after_fd_dup = false;
            tokens.push(Token::Pipe);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"[[")
            && matches!(bytes.get(i + 2), Some(b' ' | b'\t' | b'\n' | b'\r'))
            && at_command_position(&tokens)
        {
            let (toks, end) = scan_cond(src, i + 2)?;
            tokens.push(Token::Cond(toks));
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"((")
            && (at_command_position(&tokens)
                || matches!(tokens.last(), Some(Token::Word(w)) if w == "for"))
        {
            if let Ok(end) = scan_arith_end(src, i + 2) {
                tokens.push(Token::Arith(src[i + 2..end - 2].to_string()));
                i = end;
                continue;
            }
        }
        if b == b'&' {
            after_fd_dup = false;
            // Keep `2>&1` / `&>` inside redirects (handled during word scan); standalone `&` here
            if bytes.get(i + 1) == Some(&b'>') {
                let w = scan_word(src, &mut i, true)?;
                tokens.push(Token::Word(w));
            } else {
                tokens.push(Token::Amp);
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"<<<") {
            after_fd_dup = false;
            i += 3;
            while i < len && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i >= len || bytes[i] == b'\n' {
                return Err("shell parse error: expected word after `<<<`".to_string());
            }
            let w = scan_word(src, &mut i, false)?;
            tokens.push(Token::HereString(w));
            continue;
        }
        if bytes[i..].starts_with(b"<<") {
            after_fd_dup = false;
            i += 2;
            let strip_tabs = if bytes.get(i) == Some(&b'-') {
                i += 1;
                true
            } else {
                false
            };
            while i < len && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i >= len || bytes[i] == b'\n' {
                return Err("shell parse error: expected heredoc delimiter after `<<`".to_string());
            }
            let raw_delim = scan_word(src, &mut i, false)?;
            let (delim, quoted) = unquote_heredoc_delim(&raw_delim);
            if delim.is_empty() {
                return Err("shell parse error: empty heredoc delimiter".to_string());
            }
            let tok_idx = tokens.len();
            tokens.push(Token::Heredoc(HeredocData {
                body: String::new(),
                quoted,
            }));
            pending_hd.push(PendingHeredoc {
                tok_idx,
                delim,
                quoted,
                strip_tabs,
            });
            continue;
        }
        if bytes[i..].starts_with(b"<(") {
            after_fd_dup = false;
            let (inner, end) = scan_paren_body(src, i + 2)?;
            tokens.push(Token::ProcSub(inner));
            i = end;
            continue;
        }
        if b == b'(' {
            after_fd_dup = false;
            tokens.push(Token::LParen);
            i += 1;
            continue;
        }
        if b == b')' {
            after_fd_dup = false;
            tokens.push(Token::RParen);
            i += 1;
            continue;
        }

        let mut w = scan_word(src, &mut i, !after_fd_dup)?;
        // PowerShell's `*>$null` sends every stream to the null device.
        if w == "*" && !src.contains("null=") {
            let rest = src[i..].trim_start_matches('>');
            let target = rest.trim_start_matches([' ', '\t']).get(..5);
            if rest.len() < src.len() - i && target.is_some_and(|t| t.eq_ignore_ascii_case("$null"))
            {
                i = src.len() - rest.len();
                w = "&>".to_string();
            }
        }
        after_fd_dup = matches!(w.as_str(), "2>&" | "1>&" | ">&" | "0<&" | "<&");
        tokens.push(Token::Word(w));
    }

    if !pending_hd.is_empty() {
        return Err(format!(
            "shell parse error: unclosed heredoc (missing delimiter '{}')",
            pending_hd[0].delim
        ));
    }
    Ok(tokens)
}

fn unquote_heredoc_delim(raw: &str) -> (String, bool) {
    let mut out = String::with_capacity(raw.len());
    let mut quoted = false;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                quoted = true;
                for ch in chars.by_ref() {
                    if ch == '\'' {
                        break;
                    }
                    out.push(ch);
                }
            }
            '"' => {
                quoted = true;
                for ch in chars.by_ref() {
                    if ch == '"' {
                        break;
                    }
                    out.push(ch);
                }
            }
            '\\' => {
                quoted = true;
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            other => out.push(other),
        }
    }
    (out, quoted)
}

fn consume_heredoc_body(
    src: &str,
    mut i: usize,
    delim: &str,
    strip_tabs: bool,
) -> Result<(String, usize), String> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut body = String::new();
    while i < len {
        let line_start = i;
        while i < len && bytes[i] != b'\n' {
            i += 1;
        }
        let line_end = i;
        let has_nl = i < len && bytes[i] == b'\n';
        if has_nl {
            i += 1;
        }
        let raw_line = src[line_start..line_end].trim_end_matches('\r');
        let effective = if strip_tabs {
            raw_line.trim_start_matches('\t')
        } else {
            raw_line
        };
        if effective == delim {
            return Ok((body, i));
        }
        body.push_str(effective);
        if has_nl {
            body.push('\n');
        }
    }
    Err(format!(
        "shell parse error: unclosed heredoc (missing delimiter '{delim}')"
    ))
}

fn scan_paren_body(src: &str, start: usize) -> Result<(String, usize), String> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut depth = 1usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut pending_hd: Vec<(String, bool)> = Vec::new();
    while i < len {
        let b = bytes[i];
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if bytes[i..].starts_with(b"$((") {
                i = scan_arith_end(src, i + 3)?;
                continue;
            }
            if bytes[i..].starts_with(b"$(") {
                let (_, end) = scan_paren_body(src, i + 2)?;
                i = end;
                continue;
            }
            if bytes[i..].starts_with(b"${") {
                let end = find_brace_close(src, i + 2)
                    .ok_or_else(|| "shell parse error: unclosed `${`".to_string())?;
                i = end + 1;
                continue;
            }
            if b == b'"' {
                in_dq = false;
            }
            i += 1;
            continue;
        }
        // Delegate nested expansions BEFORE comment `#` and heredoc `<<` scans so `${#x}` is
        // never mistaken for a comment and `$((1 << 3))` never queues a fake heredoc delimiter.
        if bytes[i..].starts_with(b"$((") {
            i = scan_arith_end(src, i + 3)?;
            continue;
        }
        if bytes[i..].starts_with(b"$(") {
            let (_, end) = scan_paren_body(src, i + 2)?;
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"${") {
            let end = find_brace_close(src, i + 2)
                .ok_or_else(|| "shell parse error: unclosed `${`".to_string())?;
            i = end + 1;
            continue;
        }
        if bytes[i..].starts_with(b"<(") {
            let (_, end) = scan_paren_body(src, i + 2)?;
            i = end;
            continue;
        }
        // Comments outside quotes run to newline (do not close `)` inside `# foo)`).
        // `{` is a reserved word, never a comment delimiter.
        if b == b'#'
            && (i == start
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'('
                ))
        {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Consume queued heredoc bodies across newlines so `)` inside a heredoc body
        // (`echo "$(cat <<EOF\na)&b\nEOF\n)"`) never prematurely closes `$(...)`.
        if b == b'\n' {
            i += 1;
            for (delim, strip_tabs) in pending_hd.drain(..) {
                let (_, next_i) = consume_heredoc_body(src, i, &delim, strip_tabs)?;
                i = next_i;
            }
            continue;
        }
        if bytes[i..].starts_with(b"<<<") {
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"<<") {
            i += 2;
            let strip_tabs = if bytes.get(i) == Some(&b'-') {
                i += 1;
                true
            } else {
                false
            };
            while i < len && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i < len && bytes[i] != b'\n' {
                if let Ok(raw_delim) = scan_word(src, &mut i, false) {
                    let (delim, _) = unquote_heredoc_delim(&raw_delim);
                    if !delim.is_empty() {
                        pending_hd.push((delim, strip_tabs));
                    }
                }
            }
            continue;
        }
        match b {
            b'\\' if i + 1 < len => i += 2,
            b'\'' => {
                in_sq = true;
                i += 1;
            }
            b'"' => {
                in_dq = true;
                i += 1;
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((src[start..i].to_string(), i + 1));
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    Err("shell parse error: unclosed `(` in process substitution".to_string())
}

fn scan_word(src: &str, idx: &mut usize, allow_io_number: bool) -> Result<String, String> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let start = *idx;
    let mut i = *idx;
    let mut in_sq = false;
    let mut in_dq = false;

    while i < len {
        let b = bytes[i];
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_dq = false;
                i += 1;
                continue;
            }
            if bytes[i..].starts_with(b"$((") {
                let end = scan_arith_end(src, i + 3)?;
                i = end;
                continue;
            }
            if bytes[i..].starts_with(b"$(") {
                let (_, end) = scan_paren_body(src, i + 2)?;
                i = end;
                continue;
            }
            if bytes[i..].starts_with(b"${") {
                let end = find_brace_close(src, i + 2)
                    .ok_or_else(|| "shell parse error: unclosed `${`".to_string())?;
                i = end + 1;
                continue;
            }
            i += 1;
            continue;
        }

        if b == b'\\' && i + 1 < len {
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = true;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"$((") {
            let end = scan_arith_end(src, i + 3)?;
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"$(") {
            let (_, end) = scan_paren_body(src, i + 2)?;
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"${") {
            let end = find_brace_close(src, i + 2)
                .ok_or_else(|| "shell parse error: unclosed `${`".to_string())?;
            i = end + 1;
            continue;
        }
        // Split `2>`, `2>>`, `2>&`, `1>`, `0<`, `0<&`, etc. into standalone redirect operator
        // tokens so `2>&1`, `2>& 1`, `<&0`, `<& 0`, and malformed `<&0abc` all parse the FULL
        // following operand token instead of leaving trailing suffixes as command arguments.
        // Disabled (`allow_io_number = false`) when scanning the operand of an fd-dup operator
        // (`2>&1>out`, `<&0>out`, `2>& 1>out`) or heredoc/herestring word (`<<<1>out`).
        if allow_io_number
            && (b == b'>' || b == b'<')
            && i > start
            && bytes[start..i].iter().all(|c| c.is_ascii_digit())
        {
            i += 1;
            if bytes.get(i) == Some(&b'>') || bytes.get(i) == Some(&b'&') {
                i += 1;
            }
            break;
        }
        if b == b'>' && i == start {
            i += 1;
            if bytes.get(i) == Some(&b'|') {
                *idx = i + 1;
                return Ok(">".to_string());
            }
            if bytes.get(i) == Some(&b'>') || bytes.get(i) == Some(&b'&') {
                i += 1;
            }
            break;
        }
        if b == b'<' && i == start && !bytes[i..].starts_with(b"<<") && !bytes[i..].starts_with(b"<(")
        {
            i += 1;
            if bytes.get(i) == Some(&b'&') {
                i += 1;
            }
            break;
        }
        if b == b'&' && i == start && bytes.get(i + 1) == Some(&b'>') {
            i += 2;
            if bytes.get(i) == Some(&b'>') {
                i += 1;
            }
            break;
        }
        // `grid[r * cols + c]=5`, and `[two words]=5` in an array literal
        let is_key = i == start && !matches!(bytes.get(i + 1), None | Some(b' ' | b'\t' | b'['));
        if b == b'[' && (is_key || is_valid_ident(&src[start..i])) {
            let end = subscript_end(src, i + 1).filter(|&end| !src[i..end].contains('\n'));
            if let Some(end) = end.filter(|&end| src[end..].starts_with(['=', '+'])) {
                if src[end..].trim_start_matches('+').starts_with('=') {
                    i = end;
                    continue;
                }
            }
        }
        if matches!(
            b,
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>'
        ) {
            break;
        }
        i += 1;
    }

    if in_sq {
        return Err("shell parse error: unclosed single quote".to_string());
    }
    if in_dq {
        return Err("shell parse error: unclosed double quote".to_string());
    }
    *idx = i;
    Ok(src[start..i].to_string())
}

fn scan_arith_end(src: &str, start: usize) -> Result<usize, String> {
    let bytes = src.as_bytes();
    let mut i = start;
    let mut depth = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i..].starts_with(b"$(") && !bytes[i..].starts_with(b"$((") {
            let (_, end) = scan_paren_body(src, i + 2)?;
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"${") {
            let end = find_brace_close(src, i + 2)
                .ok_or_else(|| "shell parse error: unclosed `${`".to_string())?;
            i = end + 1;
            continue;
        }
        if bytes[i] == b'(' {
            depth += 1;
            i += 1;
        } else if bytes[i] == b')' {
            if depth == 0 && bytes[i + 1] == b')' {
                return Ok(i + 2);
            }
            depth = depth.saturating_sub(1);
            i += 1;
        } else {
            i += 1;
        }
    }
    Err("shell parse error: unclosed arithmetic expansion `$(()`".to_string())
}

// ============================================================================
// AST & Recursive-Descent Parser
// ============================================================================

#[derive(Clone, Debug)]
enum AndOrOp {
    And,
    Or,
}

#[derive(Clone, Debug)]
enum SimpleItem {
    Word(String),
    ProcSub(Vec<Stmt>),
}

#[derive(Clone, Debug)]
enum PlanRedir {
    InFile(String),
    HereDoc(HeredocData),
    HereString(String),
    /// `< <(commands)`
    InProc(Vec<Stmt>),
    OutFile { target: String, append: bool },
    ErrFile { target: String, append: bool },
    BothFile { target: String, append: bool },
    ErrToOut,
    OutToErr,
    OutToOut,
    ErrToErr,
    InToIn,
}

#[derive(Clone, Debug)]
struct SimpleCmd {
    items: Vec<SimpleItem>,
    redirects: Vec<PlanRedir>,
}

#[derive(Clone, Debug)]
enum Stmt {
    AndOr {
        first: Box<Stmt>,
        rest: Vec<(AndOrOp, Stmt)>,
    },
    Pipeline {
        negated: bool,
        stages: Vec<Stmt>,
    },
    Redirected {
        stmt: Box<Stmt>,
        redirects: Vec<PlanRedir>,
    },
    For {
        var: String,
        words: Option<Vec<String>>,
        body: Vec<Stmt>,
    },
    If {
        branches: Vec<(Vec<Stmt>, Vec<Stmt>)>,
        else_body: Option<Vec<Stmt>>,
    },
    While {
        until: bool,
        cond: Vec<Stmt>,
        body: Vec<Stmt>,
    },
    Case {
        word: String,
        arms: Vec<(Vec<String>, Vec<Stmt>)>,
    },
    FuncDef {
        name: String,
        body: Vec<Stmt>,
    },
    Subshell(Vec<Stmt>),
    BraceGroup(Vec<Stmt>),
    ArrayAssign {
        name: String,
        elements: Vec<String>,
        append: bool,
    },
    ForArith {
        init: String,
        cond: String,
        step: String,
        body: Vec<Stmt>,
    },
    Cond(CondExpr),
    Arith(String),
    Simple(SimpleCmd),
}

#[derive(Clone, Debug)]
enum CondExpr {
    Or(Box<CondExpr>, Box<CondExpr>),
    And(Box<CondExpr>, Box<CondExpr>),
    Not(Box<CondExpr>),
    Unary(String, String),
    Binary(String, String, String),
}

struct CondParser {
    toks: Vec<CondTok>,
    pos: usize,
    depth: usize,
}

impl CondParser {
    fn parse(toks: Vec<CondTok>) -> Result<CondExpr, String> {
        let mut p = Self {
            toks,
            pos: 0,
            depth: 0,
        };
        let expr = p.or_expr()?;
        match p.toks.get(p.pos) {
            None => Ok(expr),
            Some(_) => Err("shell parse error: unexpected token inside `[[ ]]`".to_string()),
        }
    }

    fn eat(&mut self, tok: &CondTok) -> bool {
        let hit = self.toks.get(self.pos) == Some(tok);
        self.pos += usize::from(hit);
        hit
    }

    fn word(&mut self) -> Result<String, String> {
        match self.toks.get(self.pos) {
            Some(CondTok::Word(w)) => {
                self.pos += 1;
                Ok(w.clone())
            }
            _ => Err("shell parse error: expected an operand inside `[[ ]]`".to_string()),
        }
    }

    fn or_expr(&mut self) -> Result<CondExpr, String> {
        let mut lhs = self.and_expr()?;
        while self.eat(&CondTok::Or) {
            lhs = CondExpr::Or(Box::new(lhs), Box::new(self.and_expr()?));
        }
        Ok(lhs)
    }

    fn and_expr(&mut self) -> Result<CondExpr, String> {
        let mut lhs = self.primary()?;
        while self.eat(&CondTok::And) {
            lhs = CondExpr::And(Box::new(lhs), Box::new(self.primary()?));
        }
        Ok(lhs)
    }

    fn primary(&mut self) -> Result<CondExpr, String> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err("shell parse error: `[[ ]]` is nested too deeply".to_string());
        }
        let expr = if self.eat(&CondTok::Not) {
            CondExpr::Not(Box::new(self.primary()?))
        } else if self.eat(&CondTok::LParen) {
            let inner = self.or_expr()?;
            if !self.eat(&CondTok::RParen) {
                return Err("shell parse error: expected `)` inside `[[ ]]`".to_string());
            }
            inner
        } else {
            let first = self.word()?;
            let is_unary = first.len() == 2 && first.starts_with('-');
            match self.toks.get(self.pos) {
                Some(CondTok::Word(op)) if is_cond_binary_op(op) => {
                    let op = op.clone();
                    self.pos += 1;
                    CondExpr::Binary(first, op, self.word()?)
                }
                Some(CondTok::Word(_)) if is_unary => CondExpr::Unary(first, self.word()?),
                Some(CondTok::Word(op)) => {
                    return Err(format!(
                        "shell parse error: unknown operator '{op}' inside `[[ ]]`"
                    ));
                }
                _ => CondExpr::Unary("-n".to_string(), first),
            }
        };
        self.depth -= 1;
        Ok(expr)
    }
}

fn is_cond_binary_op(op: &str) -> bool {
    matches!(
        op,
        "=" | "=="
            | "!="
            | "=~"
            | "<"
            | ">"
            | "-eq"
            | "-ne"
            | "-lt"
            | "-le"
            | "-gt"
            | "-ge"
            | "-nt"
            | "-ot"
            | "-ef"
    )
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_n(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.pos + offset)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let t = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek(), Some(Token::Newline)) {
            self.pos += 1;
        }
    }

    fn skip_seps(&mut self) {
        while matches!(self.peek(), Some(Token::Newline | Token::Semi)) {
            self.pos += 1;
        }
    }

    fn peek_word(&self) -> Option<&str> {
        match self.peek() {
            Some(Token::Word(w)) => Some(w.as_str()),
            _ => None,
        }
    }

    fn expect_word(&mut self, expected: &str) -> Result<(), String> {
        self.skip_seps();
        match self.peek_word() {
            Some(w) if w == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(format!(
                "shell parse error: expected '{expected}', found {:?}",
                other
            )),
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(format!(
                "shell parse error: nesting exceeds maximum depth ({MAX_PARSE_DEPTH})"
            ));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_list_until(&mut self, stops: &[&str], stop_rparen: bool, stop_dsemi: bool) -> Result<Vec<Stmt>, String> {
        let mut stmts = Vec::new();
        loop {
            self.skip_seps();
            match self.peek() {
                None => break,
                Some(Token::RParen) if stop_rparen => break,
                Some(Token::DoubleSemi) if stop_dsemi => break,
                Some(Token::Word(w)) if stops.contains(&w.as_str()) => break,
                Some(Token::Amp) => {
                    return Err("shell parse error: background `&` is not supported in compound script".to_string());
                }
                _ => {}
            }
            let st = self.parse_and_or()?;
            stmts.push(st);
            match self.peek() {
                Some(Token::Semi | Token::Newline) => {
                    self.pos += 1;
                }
                Some(Token::Amp) => {
                    return Err("shell parse error: background `&` is not supported in compound script".to_string());
                }
                Some(Token::RParen) if stop_rparen => break,
                Some(Token::DoubleSemi) if stop_dsemi => break,
                Some(Token::Word(w)) if stops.contains(&w.as_str()) => break,
                None => break,
                other => {
                    return Err(format!("shell parse error: unexpected token {:?}", other));
                }
            }
        }
        Ok(stmts)
    }

    fn parse_and_or(&mut self) -> Result<Stmt, String> {
        let first = self.parse_pipeline()?;
        let mut rest = Vec::new();
        while let Some(op) = match self.peek() {
            Some(Token::AndIf) => Some(AndOrOp::And),
            Some(Token::OrIf) => Some(AndOrOp::Or),
            _ => None,
        } {
            self.pos += 1;
            self.skip_newlines();
            let rhs = self.parse_pipeline()?;
            rest.push((op, rhs));
        }
        if rest.is_empty() {
            Ok(first)
        } else {
            Ok(Stmt::AndOr {
                first: Box::new(first),
                rest,
            })
        }
    }

    fn parse_pipeline(&mut self) -> Result<Stmt, String> {
        let mut negated = false;
        while self.peek_word() == Some("!") {
            negated = !negated;
            self.pos += 1;
        }
        let first = self.parse_command()?;
        let mut stages = vec![first];
        while matches!(self.peek(), Some(Token::Pipe | Token::PipeBoth)) {
            if matches!(self.peek(), Some(Token::PipeBoth)) {
                let stage = stages.pop().unwrap();
                stages.push(Stmt::Redirected {
                    stmt: Box::new(stage),
                    redirects: vec![PlanRedir::ErrToOut],
                });
            }
            self.pos += 1;
            self.skip_newlines();
            stages.push(self.parse_command()?);
        }
        if stages.len() == 1 && !negated {
            Ok(stages.pop().unwrap())
        } else {
            Ok(Stmt::Pipeline { negated, stages })
        }
    }

    fn try_parse_one_redir(&mut self) -> Result<Option<PlanRedir>, String> {
        match self.peek() {
            Some(Token::Heredoc(hd)) => {
                let hd = hd.clone();
                self.pos += 1;
                Ok(Some(PlanRedir::HereDoc(hd)))
            }
            Some(Token::HereString(hs)) => {
                let hs = hs.clone();
                self.pos += 1;
                Ok(Some(PlanRedir::HereString(hs)))
            }
            Some(Token::Word(w)) if is_redir_token(w) => {
                let op = w.clone();
                self.pos += 1;
                match op.as_str() {
                    "2>&" | "1>&" | ">&" | "0<&" | "<&" => {
                        let Some(Token::Word(operand)) = self.next() else {
                            return Err(format!(
                                "shell parse error: expected file descriptor after '{op}'"
                            ));
                        };
                        match (op.as_str(), operand.as_str()) {
                            ("2>&", "1") => Ok(Some(PlanRedir::ErrToOut)),
                            ("2>&", "2") => Ok(Some(PlanRedir::ErrToErr)),
                            ("1>&" | ">&", "2") => Ok(Some(PlanRedir::OutToErr)),
                            ("1>&" | ">&", "1") => Ok(Some(PlanRedir::OutToOut)),
                            ("0<&" | "<&", "0") => Ok(Some(PlanRedir::InToIn)),
                            _ => Err(format!(
                                "shell parse error: unsupported redirection '{op}{operand}'"
                            )),
                        }
                    }
                    "<" | "0<" => {
                        if let Some(Token::ProcSub(inner)) = self.peek().cloned() {
                            self.pos += 1;
                            return Ok(Some(PlanRedir::InProc(self.parse_nested(&inner)?)));
                        }
                        let Some(Token::Word(target)) = self.next() else {
                            return Err(format!("shell parse error: expected filename after '{op}'"));
                        };
                        if is_redir_token(&target) {
                            return Err(format!(
                                "shell parse error: unexpected redirection token '{target}' after '{op}'"
                            ));
                        }
                        Ok(Some(PlanRedir::InFile(target)))
                    }
                    ">" | "1>" | ">>" | "1>>" => {
                        let append = op.ends_with(">>");
                        let Some(Token::Word(target)) = self.next() else {
                            return Err(format!("shell parse error: expected filename after '{op}'"));
                        };
                        if is_redir_token(&target) {
                            return Err(format!(
                                "shell parse error: unexpected redirection token '{target}' after '{op}'"
                            ));
                        }
                        Ok(Some(PlanRedir::OutFile { target, append }))
                    }
                    "2>" | "2>>" => {
                        let append = op.ends_with(">>");
                        let Some(Token::Word(target)) = self.next() else {
                            return Err(format!("shell parse error: expected filename after '{op}'"));
                        };
                        if is_redir_token(&target) {
                            return Err(format!(
                                "shell parse error: unexpected redirection token '{target}' after '{op}'"
                            ));
                        }
                        Ok(Some(PlanRedir::ErrFile { target, append }))
                    }
                    "&>" | "&>>" => {
                        let append = op.ends_with(">>");
                        let Some(Token::Word(target)) = self.next() else {
                            return Err(format!("shell parse error: expected filename after '{op}'"));
                        };
                        if is_redir_token(&target) {
                            return Err(format!(
                                "shell parse error: unexpected redirection token '{target}' after '{op}'"
                            ));
                        }
                        Ok(Some(PlanRedir::BothFile { target, append }))
                    }
                    other => Err(format!("shell parse error: unsupported redirection '{other}'")),
                }
            }
            _ => Ok(None),
        }
    }

    fn parse_nested(&self, src: &str) -> Result<Vec<Stmt>, String> {
        let mut sub_parser = Parser::new(tokenize_script(src)?);
        sub_parser.depth = self.depth + 1;
        if sub_parser.depth > MAX_PARSE_DEPTH {
            return Err("shell parse error: process substitution nesting too deep".to_string());
        }
        let stmts = sub_parser.parse_list_until(&[], false, false)?;
        match sub_parser.peek() {
            None => Ok(stmts),
            Some(tok) => Err(format!("shell parse error: unexpected token {tok:?}")),
        }
    }

    /// Parses the elements of `name=(...)` after the opening parenthesis.
    fn parse_array_elements(&mut self) -> Result<Vec<String>, String> {
        let mut elements = Vec::new();
        loop {
            self.skip_newlines();
            match self.next() {
                Some(Token::RParen) => return Ok(elements),
                Some(Token::Word(elem)) => elements.push(elem),
                None => return Err("shell parse error: unclosed array literal `(`".to_string()),
                other => {
                    return Err(format!(
                        "shell parse error: unexpected token {other:?} inside array literal"
                    ));
                }
            }
        }
    }

    fn parse_trailing_redirs(&mut self) -> Result<Vec<PlanRedir>, String> {
        let mut redirs = Vec::new();
        while let Some(r) = self.try_parse_one_redir()? {
            redirs.push(r);
        }
        Ok(redirs)
    }

    fn wrap_trailing_redirs(&mut self, stmt: Stmt) -> Result<Stmt, String> {
        let redirects = self.parse_trailing_redirs()?;
        if redirects.is_empty() {
            Ok(stmt)
        } else {
            Ok(Stmt::Redirected {
                stmt: Box::new(stmt),
                redirects,
            })
        }
    }

    fn parse_command(&mut self) -> Result<Stmt, String> {
        self.skip_newlines();
        match self.peek() {
            Some(Token::LParen) => {
                self.enter()?;
                self.pos += 1;
                let body = self.parse_list_until(&[], true, false)?;
                if !matches!(self.next(), Some(Token::RParen)) {
                    return Err("shell parse error: expected `)` to close subshell".to_string());
                }
                self.leave();
                self.wrap_trailing_redirs(Stmt::Subshell(body))
            }
            Some(Token::Word(w)) if w == "{" => {
                self.enter()?;
                self.pos += 1;
                let body = self.parse_list_until(&["}"], false, false)?;
                self.expect_word("}")?;
                self.leave();
                self.wrap_trailing_redirs(Stmt::BraceGroup(body))
            }
            Some(Token::Word(w)) if w == "for" => {
                let s = self.parse_for()?;
                self.wrap_trailing_redirs(s)
            }
            Some(Token::Word(w)) if w == "if" => {
                let s = self.parse_if()?;
                self.wrap_trailing_redirs(s)
            }
            Some(Token::Word(w)) if w == "while" => {
                let s = self.parse_while(false)?;
                self.wrap_trailing_redirs(s)
            }
            Some(Token::Word(w)) if w == "until" => {
                let s = self.parse_while(true)?;
                self.wrap_trailing_redirs(s)
            }
            Some(Token::Word(w)) if w == "case" => {
                let s = self.parse_case()?;
                self.wrap_trailing_redirs(s)
            }
            Some(Token::Cond(toks)) => {
                let expr = CondParser::parse(toks.clone())?;
                self.pos += 1;
                self.wrap_trailing_redirs(Stmt::Cond(expr))
            }
            Some(Token::Arith(expr)) => {
                let expr = expr.clone();
                self.pos += 1;
                self.wrap_trailing_redirs(Stmt::Arith(expr))
            }
            Some(Token::Word(w)) if matches!(w.as_str(), "select" | "coproc") => Err(format!(
                "shell parse error: `{w}` is not supported by fastsh"
            )),
            Some(Token::Word(w)) if w == "function" => self.parse_function_kw(),
            Some(Token::Word(w)) => {
                // Function definition `name() { ... }`
                if is_valid_ident(w)
                    && matches!(self.peek_n(1), Some(Token::LParen))
                    && matches!(self.peek_n(2), Some(Token::RParen))
                {
                    let name = w.clone();
                    self.pos += 3;
                    return self.parse_function_body(name);
                }
                // Array assignment `name=( ... )` / `name+=( ... )`
                if matches!(self.peek_n(1), Some(Token::LParen)) {
                    if let Some((name, append)) = array_literal_lhs(w) {
                        let name = name.to_string();
                        self.pos += 2;
                        let elements = self.parse_array_elements()?;
                        return Ok(Stmt::ArrayAssign {
                            name,
                            elements,
                            append,
                        });
                    }
                }
                self.parse_simple()
            }
            Some(Token::Heredoc(_) | Token::HereString(_) | Token::ProcSub(_)) => {
                self.parse_simple()
            }
            other => Err(format!("shell parse error: unexpected token {:?}", other)),
        }
    }

    fn parse_for(&mut self) -> Result<Stmt, String> {
        self.enter()?;
        self.pos += 1; // `for`
        if let Some(Token::Arith(header)) = self.peek().cloned() {
            self.pos += 1;
            let parts: Vec<&str> = header.split(';').collect();
            let [init, cond, step] = parts.as_slice() else {
                return Err("shell parse error: expected `for ((init; test; step))`".to_string());
            };
            self.skip_seps();
            self.expect_word("do")?;
            let body = self.parse_list_until(&["done"], false, false)?;
            self.expect_word("done")?;
            self.leave();
            return Ok(Stmt::ForArith {
                init: init.trim().to_string(),
                cond: cond.trim().to_string(),
                step: step.trim().to_string(),
                body,
            });
        }
        let var = match self.next() {
            Some(Token::Word(w)) if is_valid_ident(&w) => w,
            other => {
                return Err(format!(
                    "shell parse error: invalid variable name in `for`: {:?}",
                    other
                ));
            }
        };
        self.skip_newlines();
        let words = if self.peek_word() == Some("in") {
            self.pos += 1;
            let mut list = Vec::new();
            while let Some(Token::Word(w)) = self.peek() {
                if w == "do" {
                    break;
                }
                list.push(w.clone());
                self.pos += 1;
            }
            Some(list)
        } else {
            None
        };
        self.skip_seps();
        self.expect_word("do")?;
        let body = self.parse_list_until(&["done"], false, false)?;
        self.expect_word("done")?;
        self.leave();
        Ok(Stmt::For { var, words, body })
    }

    fn parse_if(&mut self) -> Result<Stmt, String> {
        self.enter()?;
        self.pos += 1; // `if`
        let mut branches = Vec::new();
        let cond = self.parse_list_until(&["then"], false, false)?;
        self.expect_word("then")?;
        let body = self.parse_list_until(&["elif", "else", "fi"], false, false)?;
        branches.push((cond, body));

        while self.peek_word() == Some("elif") {
            self.pos += 1;
            let c = self.parse_list_until(&["then"], false, false)?;
            self.expect_word("then")?;
            let b = self.parse_list_until(&["elif", "else", "fi"], false, false)?;
            branches.push((c, b));
        }

        let else_body = if self.peek_word() == Some("else") {
            self.pos += 1;
            Some(self.parse_list_until(&["fi"], false, false)?)
        } else {
            None
        };
        self.expect_word("fi")?;
        self.leave();
        Ok(Stmt::If {
            branches,
            else_body,
        })
    }

    fn parse_while(&mut self, until: bool) -> Result<Stmt, String> {
        self.enter()?;
        self.pos += 1; // `while` / `until`
        let cond = self.parse_list_until(&["do"], false, false)?;
        self.expect_word("do")?;
        let body = self.parse_list_until(&["done"], false, false)?;
        self.expect_word("done")?;
        self.leave();
        Ok(Stmt::While { until, cond, body })
    }

    fn parse_case(&mut self) -> Result<Stmt, String> {
        self.enter()?;
        self.pos += 1; // `case`
        let word = match self.next() {
            Some(Token::Word(w)) => w,
            other => {
                return Err(format!(
                    "shell parse error: expected subject word after `case`, got {:?}",
                    other
                ));
            }
        };
        self.skip_newlines();
        self.expect_word("in")?;
        let mut arms = Vec::new();
        loop {
            self.skip_newlines();
            if self.peek_word() == Some("esac") {
                self.pos += 1;
                break;
            }
            if matches!(self.peek(), Some(Token::LParen)) {
                self.pos += 1;
            }
            let mut pats = Vec::new();
            loop {
                match self.next() {
                    Some(Token::Word(p)) => pats.push(p),
                    other => {
                        return Err(format!(
                            "shell parse error: expected pattern in `case`, got {:?}",
                            other
                        ));
                    }
                }
                if matches!(self.peek(), Some(Token::Pipe)) {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err("shell parse error: expected `)` after `case` pattern".to_string());
            }
            let body = self.parse_list_until(&["esac"], false, true)?;
            arms.push((pats, body));
            if matches!(self.peek(), Some(Token::DoubleSemi)) {
                self.pos += 1;
            }
        }
        self.leave();
        Ok(Stmt::Case { word, arms })
    }

    fn parse_function_kw(&mut self) -> Result<Stmt, String> {
        self.pos += 1; // `function`
        let name = match self.next() {
            Some(Token::Word(w)) if is_valid_ident(&w) => w,
            other => {
                return Err(format!(
                    "shell parse error: invalid function name {:?}",
                    other
                ));
            }
        };
        if matches!(self.peek(), Some(Token::LParen)) && matches!(self.peek_n(1), Some(Token::RParen))
        {
            self.pos += 2;
        }
        self.parse_function_body(name)
    }

    fn parse_function_body(&mut self, name: String) -> Result<Stmt, String> {
        self.enter()?;
        self.skip_newlines();
        let body_stmt = if self.peek_word() == Some("{") {
            self.pos += 1;
            let stmts = self.parse_list_until(&["}"], false, false)?;
            self.expect_word("}")?;
            Stmt::BraceGroup(stmts)
        } else {
            self.parse_command()?
        };
        let redirects = self.parse_trailing_redirs()?;
        self.leave();
        let body = if redirects.is_empty() {
            match body_stmt {
                Stmt::BraceGroup(stmts) => stmts,
                other => vec![other],
            }
        } else {
            vec![Stmt::Redirected {
                stmt: Box::new(body_stmt),
                redirects,
            }]
        };
        Ok(Stmt::FuncDef { name, body })
    }

    fn parse_simple(&mut self) -> Result<Stmt, String> {
        let mut array_values = Vec::new();
        let mut items: Vec<SimpleItem> = Vec::new();
        let mut redirects = Vec::new();
        loop {
            if let Some(redir) = self.try_parse_one_redir()? {
                redirects.push(redir);
                continue;
            }
            match self.peek().cloned() {
                Some(Token::Word(w)) => {
                    // Stop if reserved closing token appears at start (handled by caller)
                    if items.is_empty()
                        && redirects.is_empty()
                        && matches!(w.as_str(), "then" | "elif" | "else" | "fi" | "do" | "done" | "esac" | "}")
                    {
                        break;
                    }
                    self.pos += 1;
                    // `declare -A m=(...)`: declare the name, then assign the elements.
                    if matches!(self.peek(), Some(Token::LParen)) {
                        let declares = matches!(items.first(), Some(SimpleItem::Word(c)) if matches!(
                            c.as_str(),
                            "declare" | "typeset" | "local" | "readonly" | "export"
                        ));
                        if let (true, Some((name, append))) = (declares, array_literal_lhs(&w)) {
                            self.pos += 1;
                            let elements = self.parse_array_elements()?;
                            items.push(SimpleItem::Word(name.to_string()));
                            array_values.push(Stmt::ArrayAssign {
                                name: name.to_string(),
                                elements,
                                append,
                            });
                            continue;
                        }
                    }
                    items.push(SimpleItem::Word(w));
                }
                Some(Token::ProcSub(inner_src)) => {
                    let sub_stmts = self.parse_nested(&inner_src)?;
                    items.push(SimpleItem::ProcSub(sub_stmts));
                    self.pos += 1;
                }
                _ => break,
            }
        }
        if items.is_empty() && redirects.is_empty() {
            return Err("shell parse error: empty command".to_string());
        }
        let cmd = Stmt::Simple(SimpleCmd { items, redirects });
        if array_values.is_empty() {
            return Ok(cmd);
        }
        array_values.insert(0, cmd);
        Ok(Stmt::BraceGroup(array_values))
    }
}

/// Splits the `name=` / `name+=` before an array literal into its name and append flag.
fn array_literal_lhs(word: &str) -> Option<(&str, bool)> {
    let lhs = word.strip_suffix('=')?;
    let name = lhs.strip_suffix('+').unwrap_or(lhs);
    is_valid_ident(name).then_some((name, name.len() != lhs.len()))
}

/// Appends the backtick substitution opening at `open` as `$(...)`; returns the index after it.
fn push_backtick_subst(
    src: &str,
    open: usize,
    in_dq: bool,
    out: &mut String,
) -> Result<usize, String> {
    let close = find_backtick_close(src.as_bytes(), open)
        .ok_or_else(|| "shell parse error: unclosed backtick".to_string())?;
    let inner = unescape_backtick_body(&src[open + 1..close], in_dq);
    // A leading `(` must not read as `$((`, nor a trailing comment swallow the `)`.
    out.push_str(if inner.starts_with('(') { "$( " } else { "$(" });
    out.push_str(&inner);
    out.push_str(if inner.contains('#') { "\n)" } else { ")" });
    Ok(close + 1)
}

/// Rewrites `` `cmd` `` to `$(cmd)` so the evaluator has a single substitution form. Single
/// quotes, comments, escapes and quoted heredoc bodies stay untouched; `$(...)` bodies are
/// copied as they are because they are parsed (and rewritten) on their own.
fn rewrite_backticks(src: &str) -> Result<std::borrow::Cow<'_, str>, String> {
    if !src.contains('`') {
        return Ok(src.into());
    }
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len() + 16);
    let mut copied = 0usize;
    let mut i = 0usize;
    let mut in_dq = false;
    let mut pending: Vec<(String, bool, bool)> = Vec::new();
    while i < bytes.len() {
        let rest = &bytes[i..];
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
        } else if b == b'`' {
            out.push_str(&src[copied..i]);
            i = push_backtick_subst(src, i, in_dq, &mut out)?;
            copied = i;
        } else if rest.starts_with(b"$((") {
            i = scan_arith_end(src, i + 3)?;
        } else if rest.starts_with(b"$(") {
            i = scan_paren_body(src, i + 2)?.1;
        } else if b == b'"' {
            in_dq = !in_dq;
            i += 1;
        } else if in_dq {
            i += 1;
        } else if b == b'\'' {
            i = memchr::memchr(b'\'', &bytes[i + 1..]).map_or(bytes.len(), |n| i + n + 2);
        } else if b == b'#' && (i == 0 || b" \t\n\r;&|(".contains(&bytes[i - 1])) {
            i = memchr::memchr(b'\n', rest).map_or(bytes.len(), |n| i + n);
        } else if rest.starts_with(b"<<<") {
            i += 3;
        } else if rest.starts_with(b"<<") {
            i += 2;
            let strip_tabs = bytes.get(i) == Some(&b'-');
            i += usize::from(strip_tabs);
            while matches!(bytes.get(i), Some(b' ' | b'\t')) {
                i += 1;
            }
            if !matches!(bytes.get(i), None | Some(b'\n')) {
                let (delim, quoted) = unquote_heredoc_delim(&scan_word(src, &mut i, false)?);
                pending.push((delim, quoted, strip_tabs));
            }
        } else if b == b'\n' {
            i += 1;
            for (delim, quoted, strip_tabs) in pending.drain(..) {
                let end = consume_heredoc_body(src, i, &delim, strip_tabs)?.1;
                while !quoted && i < end {
                    let body = &bytes[i..end];
                    if body[0] == b'\\' {
                        i += 2;
                    } else if body[0] == b'`' {
                        out.push_str(&src[copied..i]);
                        i = push_backtick_subst(&src[..end], i, false, &mut out)?;
                        copied = i;
                    } else if body.starts_with(b"$(") && !body.starts_with(b"$((") {
                        i = scan_paren_body(src, i + 2)?.1;
                    } else {
                        i += 1;
                    }
                }
                i = end;
            }
        } else {
            i += 1;
        }
    }
    out.push_str(&src[copied..]);
    Ok(out.into())
}

/// Decodes the body of `$'...'` (without the quotes) into the bytes bash would produce.
fn decode_ansi_c(body: &str) -> String {
    let b = body.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    let number = |start: usize, radix: u32, max: usize| -> (u32, usize) {
        let mut val = 0u32;
        let mut end = start;
        while end < b.len() && end - start < max {
            let Some(d) = (b[end] as char).to_digit(radix) else {
                break;
            };
            val = val.wrapping_mul(radix).wrapping_add(d);
            end += 1;
        }
        (val, end)
    };
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let esc = b[i + 1];
        i += 2;
        let simple = match esc {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'a' => 7,
            b'b' => 8,
            b'e' | b'E' => 27,
            b'f' => 12,
            b'v' => 11,
            b'\\' | b'\'' | b'"' | b'?' => esc,
            b'0'..=b'7' => {
                let (val, end) = number(i - 1, 8, 3);
                i = end;
                val as u8
            }
            b'x' | b'u' | b'U' => {
                let max = match esc {
                    b'x' => 2,
                    b'u' => 4,
                    _ => 8,
                };
                let (val, end) = number(i, 16, max);
                if end == i {
                    out.push(b'\\');
                    esc
                } else {
                    i = end;
                    if esc != b'x' {
                        let ch = char::from_u32(val).unwrap_or(char::REPLACEMENT_CHARACTER);
                        out.extend_from_slice(ch.encode_utf8(&mut [0u8; 4]).as_bytes());
                        continue;
                    }
                    val as u8
                }
            }
            b'c' if i < b.len() => {
                i += 1;
                b[i - 1] & 0x1f
            }
            _ => {
                out.push(b'\\');
                esc
            }
        };
        // Arguments are NUL-terminated, so bash ends the string at an encoded NUL.
        if simple == 0 {
            break;
        }
        out.push(simple);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Rewrites `$'...'` to an ordinary single-quoted string holding the decoded text and `$"..."`
/// to `"..."`, so every later scanner sees only plain quotes. Ordinary quotes, comments and
/// heredoc bodies stay as they are.
pub(crate) fn lower_dollar_quotes(src: &str) -> std::borrow::Cow<'_, str> {
    if !src.contains("$'") && !src.contains("$\"") {
        return src.into();
    }
    let mut out = String::with_capacity(src.len() + 16);
    lower_code(src, 0, None, &mut out, 0);
    out.into()
}

fn lower_copy(src: &str, from: usize, to: usize, out: &mut String) -> usize {
    let mut end = to.min(src.len());
    while !src.is_char_boundary(end) {
        end += 1;
    }
    out.push_str(&src[from..end]);
    end
}

/// Copies the quoted or escaped element starting at `i`, lowering dollar quotes. Returns `None`
/// when no such element starts there.
fn lower_element(
    src: &str,
    i: usize,
    in_dq: bool,
    allow_ansi: bool,
    out: &mut String,
    depth: usize,
) -> Option<usize> {
    let bytes = src.as_bytes();
    let rest = &bytes[i..];
    if depth > MAX_PARSE_DEPTH {
        return Some(lower_copy(src, i, src.len(), out));
    }
    if rest[0] == b'\\' {
        return Some(lower_copy(src, i, i + 2, out));
    }
    if rest[0] == b'`' {
        out.push('`');
        return Some(lower_code(src, i + 1, Some(b'`'), out, depth + 1));
    }
    if rest.starts_with(b"$((") {
        if let Ok(end) = scan_arith_end(src, i + 3) {
            return Some(lower_copy(src, i, end, out));
        }
    }
    if rest.starts_with(b"$(") {
        out.push_str("$(");
        return Some(lower_code(src, i + 2, Some(b')'), out, depth + 1));
    }
    if rest.starts_with(b"${") {
        return Some(lower_param(src, i, in_dq, out, depth + 1));
    }
    if allow_ansi && rest.starts_with(b"$'") {
        let mut end = i + 2;
        while end < bytes.len() && bytes[end] != b'\'' {
            end += if bytes[end] == b'\\' { 2 } else { 1 };
        }
        if end >= bytes.len() {
            return Some(lower_copy(src, i, bytes.len(), out));
        }
        out.push_str(&shell_single_quote(&decode_ansi_c(&src[i + 2..end])));
        return Some(end + 1);
    }
    if !in_dq && rest[0] == b'\'' {
        let end = memchr::memchr(b'\'', &rest[1..]).map_or(bytes.len(), |n| i + n + 2);
        return Some(lower_copy(src, i, end, out));
    }
    if rest[0] == b'"' || (!in_dq && rest.starts_with(b"$\"")) {
        out.push('"');
        let mut k = i + if rest[0] == b'"' { 1 } else { 2 };
        while k < bytes.len() {
            if bytes[k] == b'"' {
                out.push('"');
                return Some(k + 1);
            }
            k = match lower_element(src, k, true, false, out, depth + 1) {
                Some(next) => next,
                None => lower_copy(src, k, k + 1, out),
            };
        }
        return Some(k);
    }
    None
}

fn lower_param(src: &str, start: usize, in_dq: bool, out: &mut String, depth: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = lower_copy(src, start, start + 2, out);
    // Inside double quotes a pattern operand (`${x//$'\n'/,}`) still honours quotes, while the
    // word of `${x:-...}` does not.
    let mut op = i;
    while op < bytes.len() && (bytes[op].is_ascii_alphanumeric() || b"_[]@*!".contains(&bytes[op]))
    {
        op += 1;
    }
    let quotes_active = !in_dq || matches!(bytes.get(op), Some(b'/' | b'#' | b'%' | b'^' | b','));
    while i < bytes.len() {
        if bytes[i] == b'}' {
            out.push('}');
            return i + 1;
        }
        i = match lower_element(src, i, !quotes_active, quotes_active, out, depth + 1) {
            Some(next) => next,
            None => lower_copy(src, i, i + 1, out),
        };
    }
    i
}

fn lower_code(src: &str, start: usize, close: Option<u8>, out: &mut String, depth: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = start;
    let mut parens = 0usize;
    let mut pending: Vec<(String, bool)> = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if Some(b) == close && parens == 0 {
            out.push(b as char);
            return i + 1;
        }
        if let Some(next) = lower_element(src, i, false, true, out, depth) {
            i = next;
            continue;
        }
        match b {
            b'(' => parens += 1,
            b')' => parens = parens.saturating_sub(1),
            b'#' if i == 0 || b" \t\n\r;&|(`".contains(&bytes[i - 1]) => {
                let end = memchr::memchr(b'\n', &bytes[i..]).map_or(bytes.len(), |n| i + n);
                i = lower_copy(src, i, end, out);
                continue;
            }
            b'<' if bytes[i..].starts_with(b"<<<") => {
                i = lower_copy(src, i, i + 3, out);
                continue;
            }
            b'<' if bytes[i..].starts_with(b"<<") => {
                let mut k = i + 2;
                let strip_tabs = bytes.get(k) == Some(&b'-');
                k += usize::from(strip_tabs);
                while matches!(bytes.get(k), Some(b' ' | b'\t')) {
                    k += 1;
                }
                if !matches!(bytes.get(k), None | Some(b'\n')) {
                    if let Ok(word) = scan_word(src, &mut k, false) {
                        pending.push((unquote_heredoc_delim(&word).0, strip_tabs));
                    }
                }
                i = lower_copy(src, i, k, out);
                continue;
            }
            b'\n' if !pending.is_empty() => {
                let mut k = i + 1;
                for (delim, strip_tabs) in pending.drain(..) {
                    k = match consume_heredoc_body(src, k, &delim, strip_tabs) {
                        Ok((_, end)) => end,
                        Err(_) => bytes.len(),
                    };
                }
                i = lower_copy(src, i, k, out);
                continue;
            }
            _ => {}
        }
        i = lower_copy(src, i, i + 1, out);
    }
    i
}

fn parse_script(src: &str) -> Result<Vec<Stmt>, String> {
    let src = &*lower_dollar_quotes(src);
    let src = &*rewrite_backticks(src)?;
    let tokens = tokenize_script(src)?;
    let mut parser = Parser::new(tokens);
    let stmts = parser.parse_list_until(&[], false, false)?;
    parser.skip_seps();
    if parser.peek().is_some() {
        return Err(format!(
            "shell parse error: unexpected trailing token {:?}",
            parser.peek()
        ));
    }
    Ok(stmts)
}

/// Whether a session can start `src`: the evaluator reads it, or Git Bash can take it over.
/// `run_plan_in_session` makes the final decision, which also depends on `--root`.
pub(crate) fn validate_script(src: &str) -> Result<(), String> {
    match parse_script(src) {
        Err(e) if git_bash(&runner_win::cached_process_env()).is_none() => Err(e),
        _ => Ok(()),
    }
}

// ============================================================================
// Preflight: a script runs as bash would run it, or it does not start at all
// ============================================================================

/// Who runs a script. Decided once, before its first command.
enum Route {
    Native(Vec<Stmt>),
    GitBash(PathBuf),
    /// PowerShell or cmd.exe, for a script written for it.
    Windows(Dialect),
    /// The one-line reason. Nothing was run.
    Refuse(String),
}

/// The single place that decides between the evaluator, another shell and a refusal.
fn decide_route(
    script: &str,
    env: &HashMap<OsString, OsString>,
    cwd: &Path,
    root: Option<&Path>,
    has_input: bool,
    bash: impl FnOnce() -> Option<PathBuf>,
) -> Route {
    let has_root = root.is_some();
    let mut check = Preflight::new(env, cwd);
    check.root = root;
    check.moves = changes_folder(script);
    let parsed = parse_script(script);
    match &parsed {
        Ok(stmts) => {
            check.sequence(stmts);
            if has_input {
                check.shared_input(stmts, false);
            }
        }
        Err(e) => check.issue = Some(e.clone()),
    }
    let runs_here = check.issue.is_none() && check.missing.is_empty() && check.gaps.is_empty();
    if let (Ok(stmts), true) = (&parsed, runs_here) {
        if !may_be_for_windows(stmts) {
            return Route::Native(stmts.clone());
        }
    }

    // Only scripts that cannot run natively get here, and those with a command in cmd's form.
    if let Some(dialect) = route_win::classify(script) {
        if !has_root {
            return Route::Windows(dialect);
        }
        let shell = match dialect {
            Dialect::PowerShell { .. } => "PowerShell",
            Dialect::Cmd { .. } => "cmd.exe",
        };
        return Route::Refuse(format!(
            "[blocked by --root: this is a {shell} script, which the fence cannot limit; nothing ran]"
        ));
    }

    // Git Bash has these tools only when PATH has them. Searching PATH takes about 5 ms, so it
    // happens here and not for every script that runs natively.
    if check.only_here.is_none() {
        check.only_here = check
            .not_in_bash
            .iter()
            .find(|name| !check.on_path(name))
            .cloned();
    }
    let reason = check.issue;
    let blocker = if has_root {
        Some("Git Bash is not used under --root".to_string())
    } else {
        check
            .only_here
            .map(|name| format!("Git Bash cannot take over because `{name}` exists only in fastsh"))
    };
    let bash = match blocker {
        None => bash(),
        Some(_) => None,
    };
    match (parsed, reason, bash) {
        (_, Some(_), Some(bash)) => {
            if git_bash_tools(&bash).is_dir() {
                if let Some(name) = check.proc_sub_consumers.iter().find(|name| {
                    !is_shell_builtin(name)
                        && !ships_with_git_bash(&bash, name)
                        && runner_win::resolve_executable(OsStr::new(name.as_str()), cwd, env)
                            .is_ok_and(|path| is_windows_program(&path))
                }) {
                    return Route::Refuse(format!(
                        "not supported by fastsh: `<(...)` with native Windows executable `{name}` (Git Bash passes MSYS2 `/proc/.../fd/N` paths that native Windows programs cannot open; use a pipe or a temporary file; nothing was run)"
                    ));
                }
            }
            Route::GitBash(bash)
        }
        (_, Some(reason), None) => {
            let why = blocker.unwrap_or_else(|| "Git Bash was not found".to_string());
            Route::Refuse(format!("{reason} ({why}; nothing was run)"))
        }
        // A command nobody has: bash reports it with status 127 and goes on, and so do we.
        // One that ships with Git Bash runs there.
        (Ok(_), None, Some(bash))
            if check
                .missing
                .iter()
                .chain(&check.gaps)
                .any(|n| ships_with_git_bash(&bash, n)) =>
        {
            Route::GitBash(bash)
        }
        // Nobody can run this form of a built-in, so the commands before it do not start either.
        (Ok(stmts), None, None)
            if !matches!(stmts.as_slice(), [Stmt::Simple(_)])
                && !script.contains("PATH=") // It may bring the program itself.
                && check.gaps.iter().any(|name| {
                    has_root || runner_win::resolve_executable(OsStr::new(name), cwd, env).is_err()
                }) =>
        {
            let why = blocker.unwrap_or_else(|| "Git Bash was not found".to_string());
            let names = check.gaps.join("`, `");
            Route::Refuse(format!(
                "not supported by fastsh: the options given to `{names}` ({why}; nothing was run)"
            ))
        }
        (Ok(stmts), None, _) => Route::Native(stmts),
        (Err(e), None, _) => Route::Refuse(e),
    }
}

/// `set NAME=VALUE && ...` sets a variable in cmd.exe. Bash accepts it and sets nothing.
fn starts_with_cmd_set(stmts: &[Stmt]) -> bool {
    let (first, more) = match stmts {
        [Stmt::AndOr { first, rest }, ..] => (first.as_ref(), !rest.is_empty()),
        [first, rest @ ..] => (first, !rest.is_empty()),
        [] => return false,
    };
    let Stmt::Simple(cmd) = first else {
        return false;
    };
    let mut words = cmd.items.iter().map(|item| match item {
        SimpleItem::Word(w) => w.as_str(),
        SimpleItem::ProcSub(_) => "",
    });
    more && words.next() == Some("set")
        && words
            .next()
            .and_then(|w| w.split_once('='))
            .is_some_and(|(name, _)| is_valid_ident(name))
}

/// Whether a command has a form that cmd.exe understands and Bash accepts without doing what was
/// meant: `type notes.txt`, `dir /b src`, `set /a N=1+2`. `route_win::classify` decides.
fn is_cmd_form<'a>(name: &str, mut args: impl Iterator<Item = &'a str>) -> bool {
    match name {
        "type" => args.any(|a| a.contains('.')),
        "dir" => args.any(|a| a.starts_with('/')),
        "set" => args
            .next()
            .is_some_and(|a| matches!(a, "/a" | "/A" | "/p" | "/P")),
        _ => false,
    }
}

fn may_be_for_windows(stmts: &[Stmt]) -> bool {
    fn any_cmd_form(stmt: &Stmt) -> bool {
        match stmt {
            Stmt::AndOr { first, rest } => {
                any_cmd_form(first) || rest.iter().any(|(_, stmt)| any_cmd_form(stmt))
            }
            Stmt::Pipeline { stages, .. } => stages.iter().any(any_cmd_form),
            Stmt::Redirected { stmt, .. } => any_cmd_form(stmt),
            Stmt::Simple(cmd) => {
                let mut words = cmd.items.iter().map(|item| match item {
                    SimpleItem::Word(w) => w.as_str(),
                    SimpleItem::ProcSub(_) => "",
                });
                words.next().is_some_and(|name| is_cmd_form(name, words))
            }
            _ => false,
        }
    }
    starts_with_cmd_set(stmts) || stmts.iter().any(any_cmd_form)
}

/// Whether a script may change its folder.
fn changes_folder(script: &str) -> bool {
    script
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| matches!(w, "cd" | "pushd" | "popd"))
}

/// Finds Git for Windows' bash; WSL and other `bash.exe` programs do not count.
fn git_bash(env: &HashMap<OsString, OsString>) -> Option<PathBuf> {
    // Without a PATH only the trusted install locations are searched, so a WSL launcher on
    // PATH does not hide an installed Git Bash.
    [&HashMap::new(), env].into_iter().find_map(|env| {
        let bash = runner_win::resolve_executable(OsStr::new("bash"), Path::new("."), env).ok()?;
        git_bash_tools(&bash)
            .join("msys-2.0.dll")
            .is_file()
            .then_some(bash)
    })
}

/// `<Git>\usr\bin` for `<Git>\bin\bash.exe` or `<Git>\usr\bin\bash.exe`.
fn git_bash_tools(bash: &Path) -> PathBuf {
    let dir = bash.parent().unwrap_or(bash);
    if dir.join("msys-2.0.dll").is_file() {
        return dir.to_path_buf();
    }
    dir.with_file_name("usr").join("bin")
}

/// Whether Windows runs this file itself. A script without such an extension runs in Git Bash,
/// where `<(...)` works.
fn is_windows_program(path: &Path) -> bool {
    path.extension().is_some_and(|ext| {
        ["exe", "com", "cmd", "bat"].iter().any(|known| ext.eq_ignore_ascii_case(known))
    })
}

fn ships_with_git_bash(bash: &Path, name: &str) -> bool {
    let tools = git_bash_tools(bash);
    tools.join(format!("{name}.exe")).is_file() || tools.join(name).is_file()
}

/// Commands that Git Bash does not have.
const FASTSH_ONLY_COMMANDS: &[&str] = &["slice", "outline", "fetch", "websearch", "compact"];

/// Bash built-ins that the evaluator does not implement.
const UNSUPPORTED_COMMANDS: &[&str] = &[
    "getopts", "coproc", "select", "bg", "fg", "jobs", "disown", "times", "enable", "help",
    "history", "caller", "compgen", "complete", "compopt", "bind", "fc", "dirs", "logout",
    "suspend", "readonly",
];

/// Assigning to these is an error in Bash.
const READ_ONLY_VARIABLES: &[&str] = &[
    "UID",
    "EUID",
    "PPID",
    "SHELLOPTS",
    "BASHOPTS",
    "BASH_VERSINFO",
];

/// Bash gives these a start value, and after an assignment they are ordinary variables. The
/// others in `UNSUPPORTED_VARIABLES` stay special.
const ASSIGNABLE_VARIABLES: &[&str] = &[
    "BASH",
    "BASH_VERSION",
    "OSTYPE",
    "MACHTYPE",
    "HOSTTYPE",
    "HOSTNAME",
    "SHLVL",
    "OPTIND",
    "OPTARG",
];

/// Variables that bash maintains and the evaluator does not.
const UNSUPPORTED_VARIABLES: &[&str] = &[
    "!",
    "_",
    "LINENO",
    "SECONDS",
    "FUNCNAME",
    "BASH_SOURCE",
    "BASH_LINENO",
    "BASH_COMMAND",
    "BASH_SUBSHELL",
    "BASH_VERSION",
    "BASH_VERSINFO",
    "BASH",
    "EPOCHSECONDS",
    "EPOCHREALTIME",
    "SRANDOM",
    "UID",
    "EUID",
    "PPID",
    "GROUPS",
    "DIRSTACK",
    "SHLVL",
    "SHELLOPTS",
    "BASHOPTS",
    "OSTYPE",
    "MACHTYPE",
    "HOSTTYPE",
    "HOSTNAME",
    "OPTIND",
    "OPTARG",
];

/// Walks a whole script, function bodies and substitutions included, without running anything.
struct Preflight<'a> {
    env: &'a HashMap<OsString, OsString>,
    cwd: &'a Path,
    root: Option<&'a Path>,
    /// The folder at this point of the script, unless only running it can tell.
    dir: Option<PathBuf>,
    /// Whether anything in the script changes the folder.
    moves: bool,
    /// Whether the part being looked at does.
    moved: bool,
    /// Functions, variables and aliases that exist for certain at this point.
    functions: HashSet<String>,
    /// Filled by the definitions looked at so far.
    function_input: HashMap<String, FunctionInput>,
    assigned: HashSet<String>,
    aliases: HashSet<String>,
    /// The first construct the evaluator does not implement, with the nearest supported form.
    issue: Option<String>,
    /// Commands that are neither built in nor on PATH.
    missing: Vec<String>,
    /// Built-ins called with options that only the real program has.
    gaps: Vec<String>,
    only_here: Option<String>,
    /// Built-ins that Git Bash runs only when a program of that name is on PATH.
    not_in_bash: BTreeSet<String>,
    /// Commands receiving positional `<(...)` arguments other than `diff`.
    proc_sub_consumers: BTreeSet<String>,
    depth: usize,
}

/// Shell commands that never read their input. The built-ins judge their own arguments.
const NO_INPUT_COMMANDS: &[&str] = &[
    "break", "continue", "return", "exit", "export", "unset", "set", "cd", "pushd", "popd", "shift",
    "local", "declare", "typeset", "readonly", "let", "trap", "shopt", "wait", "type", "command",
    "eval",
];

fn is_input(redirect: &PlanRedir) -> bool {
    matches!(
        redirect,
        PlanRedir::InFile(_)
            | PlanRedir::HereDoc(_)
            | PlanRedir::HereString(_)
            | PlanRedir::InProc(_)
    )
}

/// A command that reads the input of the statements around it.
#[derive(Clone)]
struct InputReader {
    name: String,
    args: Vec<String>,
    /// Whether it only takes what is left and shows nothing of it: `cat >/dev/null`.
    drains: bool,
}

/// What happened to the input before a point of the script, on the ways that lead there.
#[derive(Clone, Default)]
struct InputState {
    /// Whether no way leads there, as behind `exit`.
    unreachable: bool,
    /// Whether a command has read the input to its end, whichever way was taken.
    drained: bool,
    /// A command that ended before the input did, on one of the ways.
    early: Option<String>,
}

impl InputState {
    /// The point where two ways meet.
    fn or(self, other: Self) -> Self {
        match (self.unreachable, other.unreachable) {
            (true, _) => other,
            (_, true) => self,
            _ => Self {
                unreachable: false,
                drained: self.drained && other.drained,
                early: self.early.or(other.early),
            },
        }
    }

    fn nowhere() -> Self {
        Self {
            unreachable: true,
            ..Self::default()
        }
    }
}

/// How a function uses the input of its caller.
#[derive(Clone, Default)]
struct FunctionInput {
    readers: Vec<InputReader>,
    drained: bool,
    early: Option<String>,
    shared: Option<String>,
}

/// Follows the input of some statements along every way through them.
struct InputWalk<'p, 'a> {
    check: &'p Preflight<'a>,
    /// Whether the input is a file. Programs put back what they did not use of it, as the
    /// built-in `head` does.
    is_file: bool,
    /// The readers that may get an input which is still going on.
    readers: Vec<InputReader>,
    /// A command that leaves an unknown part of the input to a later one.
    shared: Option<String>,
    /// Where `exit`, `break` and `continue` lead.
    ended: InputState,
    left_loop: InputState,
    next_round: InputState,
}

/// Whether a word of a `for` loop is exactly one item, as far as its text can tell.
fn is_one_word(word: &str) -> bool {
    match word.strip_prefix('"').and_then(|w| w.strip_suffix('"')) {
        Some(quoted) => !quoted.contains(['"', '@', '`']) && !quoted.contains("$("),
        None => !word.contains(['$', '`', '*', '?', '[', '{']),
    }
}

impl<'p, 'a> InputWalk<'p, 'a> {
    fn over(check: &'p Preflight<'a>, stmts: &[Stmt], is_file: bool) -> (Self, InputState) {
        let mut walk = Self {
            check,
            is_file,
            readers: Vec::new(),
            shared: None,
            ended: InputState::nowhere(),
            left_loop: InputState::nowhere(),
            next_round: InputState::nowhere(),
        };
        let end = walk.subshell(stmts, InputState::default());
        (walk, end)
    }

    fn stmts(&mut self, stmts: &[Stmt], start: InputState) -> InputState {
        stmts.iter().fold(start, |state, stmt| self.stmt(stmt, state))
    }

    /// `exit` ends only the statements themselves.
    fn subshell(&mut self, stmts: &[Stmt], start: InputState) -> InputState {
        let outer = std::mem::replace(&mut self.ended, InputState::nowhere());
        let end = self.stmts(stmts, start);
        end.or(std::mem::replace(&mut self.ended, outer))
    }

    fn rounds(
        &mut self,
        cond: &[Stmt],
        body: &[Stmt],
        once: bool,
        start: InputState,
    ) -> InputState {
        let outer = (
            std::mem::replace(&mut self.left_loop, InputState::nowhere()),
            std::mem::replace(&mut self.next_round, InputState::nowhere()),
        );
        let mut state = start;
        let mut end = InputState::nowhere();
        // What the first round leaves meets the commands of the second one.
        for _ in 0..if once { 1 } else { 2 } {
            state = self.stmts(cond, state);
            end = end.or(state.clone());
            state = self.stmts(body, state);
            state = state.or(std::mem::replace(
                &mut self.next_round,
                InputState::nowhere(),
            ));
        }
        end = end.or(state).or(std::mem::replace(&mut self.left_loop, outer.0));
        self.next_round = outer.1;
        end
    }

    fn stmt(&mut self, stmt: &Stmt, state: InputState) -> InputState {
        if state.unreachable {
            return state;
        }
        let one = std::slice::from_ref::<Stmt>;
        match stmt {
            Stmt::AndOr { first, rest } => {
                let mut state = self.stmt(first, state);
                for (_, stmt) in rest {
                    state = self.stmt(stmt, state.clone()).or(state);
                }
                state
            }
            Stmt::Pipeline { stages, .. } => match &stages[..] {
                [only] => self.stmt(only, state),
                [first, ..] => self.subshell(one(first), state),
                [] => state,
            },
            Stmt::Redirected { stmt, redirects } if !redirects.iter().any(is_input) => {
                self.stmt(stmt, state)
            }
            Stmt::BraceGroup(body) => self.stmts(body, state),
            Stmt::Subshell(body) => self.subshell(body, state),
            Stmt::If {
                branches,
                else_body,
            } => {
                let mut state = state;
                let mut end = InputState::nowhere();
                for (cond, body) in branches {
                    state = self.stmts(cond, state);
                    end = end.or(self.stmts(body, state.clone()));
                }
                end.or(self.stmts(else_body.as_deref().unwrap_or(&[]), state))
            }
            Stmt::Case { arms, .. } => {
                let mut end = state.clone();
                for (_, body) in arms {
                    end = end.or(self.stmts(body, state.clone()));
                }
                end
            }
            Stmt::While { cond, body, .. } => self.rounds(cond, body, false, state),
            Stmt::ForArith { body, .. } => self.rounds(&[], body, false, state),
            Stmt::For { words, body, .. } => {
                let once = words.as_deref().is_some_and(|words| match words {
                    [] => true,
                    [word] => is_one_word(word),
                    _ => false,
                });
                self.rounds(&[], body, once, state)
            }
            Stmt::Simple(cmd) => {
                let leads_to = match command_words(stmt)[..] {
                    ["exit" | "return", ..] => &mut self.ended,
                    ["break", ..] => &mut self.left_loop,
                    ["continue", ..] => &mut self.next_round,
                    _ => return self.command(cmd, state),
                };
                let before = std::mem::replace(leads_to, InputState::nowhere());
                *leads_to = before.or(state);
                InputState::nowhere()
            }
            _ => state,
        }
    }

    fn command(&mut self, cmd: &SimpleCmd, mut state: InputState) -> InputState {
        let Some(reader) = self.check.as_reader(cmd) else {
            return state;
        };
        let function = self.check.function_input.get(&reader.name);
        // `read` takes one line.
        let goes_on = matches!(reader.name.as_str(), "read" | "head") || reader.stops_early();
        let drained = function.map_or(!goes_on, |function| function.drained);
        if let Some(early) = state.early.as_ref().filter(|_| !reader.drains) {
            self.shared.get_or_insert_with(|| early.clone());
        }
        let early = match function {
            Some(function) => {
                self.shared = self.shared.take().or(function.shared.clone());
                function.early.clone()
            }
            None if self.is_file && reader.name == "head" => None,
            None => reader.stops_early().then(|| reader.name.clone()),
        };
        state.early = state.early.or(early);
        if !state.drained {
            match function {
                Some(function) => self.readers.extend_from_slice(&function.readers),
                None => self.readers.push(reader),
            }
            state.drained = drained;
        }
        state
    }
}

impl InputReader {
    fn is_search(&self) -> bool {
        matches!(self.name.as_str(), "grep" | "egrep" | "fgrep" | "rg")
    }

    fn has(&self, flag: &str) -> bool {
        let specs = if self.name == "rg" { RG_FLAGS } else { GREP_FLAGS };
        PosixArgParser::parse(&self.name, specs, &self.args, ParseOptions::default())
            .is_ok_and(|parsed| parsed.has(flag))
    }

    /// Whether it ends before its input does.
    fn stops_early(&self) -> bool {
        match self.name.as_str() {
            "head" => true,
            "sed" => super::text_ops::sed_quits(&self.args),
            "awk" => crate::builtins_text::awk_input(&self.args).stops_early,
            _ => {
                self.is_search()
                    && ["quiet", "files_with_matches", "max_count"].iter().any(|f| self.has(f))
            }
        }
    }
}

impl<'a> Preflight<'a> {
    fn new(env: &'a HashMap<OsString, OsString>, cwd: &'a Path) -> Self {
        Self {
            env,
            cwd,
            root: None,
            dir: Some(cwd.to_path_buf()),
            moves: false,
            moved: false,
            functions: HashSet::new(),
            function_input: HashMap::new(),
            assigned: HashSet::new(),
            aliases: HashSet::new(),
            issue: None,
            missing: Vec::new(),
            gaps: Vec::new(),
            only_here: None,
            not_in_bash: BTreeSet::new(),
            proc_sub_consumers: BTreeSet::new(),
            depth: 0,
        }
    }

    fn report(&mut self, what: impl Into<String>) {
        let what = what.into().replace(RUN_TIME_ARG, "");
        self.issue
            .get_or_insert_with(|| format!("not supported by fastsh: {what}"));
    }

    /// Adds the functions that these statements certainly define. One in a branch or loop may
    /// never exist. A function may stand after the text that calls it.
    fn collect_functions(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            match stmt {
                Stmt::FuncDef { name, .. } => {
                    self.functions.insert(name.clone());
                }
                Stmt::AndOr { first, .. } => {
                    self.collect_functions(std::slice::from_ref(first.as_ref()));
                }
                Stmt::Redirected { stmt, .. } => {
                    self.collect_functions(std::slice::from_ref(stmt.as_ref()));
                }
                Stmt::BraceGroup(body) => self.collect_functions(body),
                _ => {}
            }
        }
    }

    /// Statements that all run, one after the other.
    fn sequence(&mut self, stmts: &[Stmt]) {
        self.collect_functions(stmts);
        self.stmts(stmts);
    }

    /// Statements whose effects end with them, such as a subshell. Tells whether they may have
    /// changed their folder.
    fn isolated(&mut self, stmts: &[Stmt]) -> bool {
        let before = (
            self.functions.clone(),
            self.assigned.clone(),
            self.aliases.clone(),
            self.dir.clone(),
            std::mem::take(&mut self.moved),
        );
        self.sequence(stmts);
        let moved = self.moved;
        (
            self.functions,
            self.assigned,
            self.aliases,
            self.dir,
            self.moved,
        ) = before;
        moved
    }

    fn scope(&mut self, stmts: &[Stmt]) {
        self.isolated(stmts);
    }

    fn folder_is_unknown(&mut self) {
        self.dir = None;
        self.moved = true;
    }

    /// Statements that may not run: nothing they define or change is certain afterwards.
    fn branch(&mut self, stmts: &[Stmt]) {
        if self.isolated(stmts) {
            self.folder_is_unknown();
        }
    }

    /// The body of a loop, or a function: it may start in a folder that a later part chose.
    fn repeated(&mut self, stmts: &[Stmt]) {
        let dir = self.dir.clone();
        if self.moves {
            self.dir = None;
        }
        let moved = self.isolated(stmts);
        self.dir = dir;
        if moved {
            self.folder_is_unknown();
        }
    }

    /// A body that runs some time later, if at all.
    fn deferred(&mut self, stmts: &[Stmt]) {
        let before = (self.dir.clone(), self.moved);
        self.repeated(stmts);
        (self.dir, self.moved) = before;
    }

    fn stmts(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            if self.issue.is_some() && self.only_here.is_some() {
                return;
            }
            self.stmt(stmt);
        }
    }

    fn stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::AndOr { first, rest } => {
                self.stmt(first);
                let names = (self.functions.clone(), self.assigned.clone());
                let moved_before = std::mem::take(&mut self.moved);
                let mut maybe_skipped = false;
                for (op, stmt) in rest {
                    maybe_skipped |= matches!(op, AndOrOp::Or);
                    self.stmt(stmt);
                    if maybe_skipped && self.moved {
                        self.dir = None;
                    }
                }
                (self.functions, self.assigned) = names;
                if self.moved {
                    self.dir = None;
                }
                self.moved |= moved_before;
            }
            Stmt::Pipeline { stages, .. } if stages.len() == 1 => self.stmts(stages),
            Stmt::Pipeline { stages, .. } => {
                self.endless_input(stages);
                for (i, stage) in stages.iter().enumerate() {
                    let stage = std::slice::from_ref(stage);
                    self.scope(stage);
                    if i > 0 {
                        self.shared_input(stage, false);
                    }
                }
            }
            Stmt::Redirected { stmt, redirects } => {
                self.redirects(redirects);
                self.stmt(stmt);
                if redirects.iter().any(|r| matches!(r, PlanRedir::InFile(_))) {
                    self.shared_input(std::slice::from_ref(stmt), true);
                }
            }
            Stmt::For { var, words, body } => {
                words.iter().flatten().for_each(|w| self.word(w));
                self.assigned.insert(var.clone());
                self.repeated(body);
            }
            Stmt::ForArith {
                init,
                cond,
                step,
                body,
            } => {
                [init, cond, step].into_iter().for_each(|w| self.word(w));
                self.repeated(body);
            }
            Stmt::If {
                branches,
                else_body,
            } => {
                for (i, (cond, body)) in branches.iter().enumerate() {
                    match i {
                        0 => self.sequence(cond),
                        _ => self.branch(cond),
                    }
                    self.branch(body);
                }
                self.branch(else_body.as_deref().unwrap_or(&[]));
            }
            Stmt::While { cond, body, .. } => {
                self.repeated(cond);
                self.repeated(body);
            }
            Stmt::Case { word, arms } => {
                self.word(word);
                for (patterns, body) in arms {
                    patterns.iter().for_each(|w| self.word(w));
                    self.branch(body);
                }
            }
            Stmt::FuncDef { name, body } => {
                self.deferred(body);
                let (walk, end) = InputWalk::over(self, body, false);
                let input = FunctionInput {
                    readers: walk.readers,
                    drained: end.drained,
                    early: end.early,
                    shared: walk.shared,
                };
                self.function_input.insert(name.clone(), input);
            }
            Stmt::Subshell(body) => self.scope(body),
            Stmt::BraceGroup(body) => self.stmts(body),
            Stmt::ArrayAssign { name, elements, .. } => {
                elements.iter().for_each(|w| self.word(w));
                self.assigned.insert(name.clone());
            }
            Stmt::Cond(expr) => self.cond(expr),
            Stmt::Arith(text) => self.word(text),
            Stmt::Simple(cmd) => self.simple(cmd),
        }
    }

    /// In `yes | sed s/y/n/ | head -1` the built-in `sed` would wait for the end of its input.
    /// The built-in `awk` works on each record as it comes; that it can `exit` does not mean that it
    /// will.
    fn endless_input(&mut self, stages: &[Stmt]) {
        const FILTERS: &[&str] = &[
            "grep", "egrep", "fgrep", "rg", "sed", "cut", "tr", "nl", "tee", "uniq", "xargs", "fold",
            "jq",
        ];
        let Some(producer) = stages.iter().position(never_ends) else {
            return;
        };
        for stage in &stages[producer + 1..] {
            let (walk, _) = InputWalk::over(self, std::slice::from_ref(stage), false);
            // Without a reader the producer finds its pipe closed.
            let mut waits = false;
            for reader in &walk.readers {
                let name = reader.name.as_str();
                if self.functions.contains(name) {
                    waits = true;
                } else if name == "head"
                    || reader.is_search() && reader.stops_early() && !reader.has("encoding")
                {
                    continue;
                } else if FILTERS.contains(&name) {
                    self.report(format!("`{name}` after a command that never ends"));
                    return;
                } else {
                    waits = true;
                }
            }
            if !waits {
                return;
            }
        }
    }

    /// In `{ head -1; cat; }` the second command gets what the first one leaves. How much that is
    /// depends on the block sizes and the timing of the real programs.
    fn shared_input(&mut self, stmts: &[Stmt], is_file: bool) {
        let (walk, _) = InputWalk::over(self, stmts, is_file);
        if let Some(name) = walk.shared {
            self.report(format!(
                "`{name}` sharing its input with a later command; use a temporary file"
            ));
        }
    }

    fn as_reader(&self, cmd: &SimpleCmd) -> Option<InputReader> {
        if cmd.redirects.iter().any(is_input) {
            return None;
        }
        let ignored = |r: &PlanRedir| matches!(r, PlanRedir::OutFile { target, .. } if target == "/dev/null");
        let words = cmd.items.iter().filter_map(|item| match item {
            SimpleItem::Word(w) => Some(w.as_str()),
            _ => None,
        });
        // An argument that is only known at run time counts as a file name.
        let mut words = words
            .skip_while(|w| split_scalar_or_indexed_assign(w).is_some())
            .map(|w| unquote_static_literal(w).unwrap_or_else(|| w.to_string()));
        let name = words.next()?;
        let args: Vec<String> = words.collect();
        let reads = match self.function_input.get(&name) {
            Some(function) => !function.readers.is_empty(),
            None => {
                self.functions.contains(&name)
                    || !NO_INPUT_COMMANDS.contains(&name.as_str())
                        && cmd_actually_reads_stdin(&name, &args)
            }
        };
        reads.then(|| InputReader {
            drains: name == "cat" && cmd.redirects.iter().any(ignored),
            name,
            args,
        })
    }

    fn cond(&mut self, expr: &CondExpr) {
        match expr {
            CondExpr::Or(a, b) | CondExpr::And(a, b) => {
                self.cond(a);
                self.cond(b);
            }
            CondExpr::Not(a) => self.cond(a),
            CondExpr::Unary(_, w) => self.word(w),
            CondExpr::Binary(a, op, b) => {
                let extglob = ["@(", "!(", "+(", "*(", "?("];
                if op != "=~" && extglob.iter().any(|p| b.contains(p)) && !b.contains('"') {
                    self.report(format!("extended pattern `{b}`; use `=~` or `case`"));
                }
                self.word(a);
                self.word(b);
            }
        }
    }

    fn redirects(&mut self, redirects: &[PlanRedir]) {
        for redir in redirects {
            match redir {
                PlanRedir::InFile(w) | PlanRedir::HereString(w) => self.word(w),
                PlanRedir::OutFile { target, .. }
                | PlanRedir::ErrFile { target, .. }
                | PlanRedir::BothFile { target, .. } => self.word(target),
                PlanRedir::HereDoc(doc) if !doc.quoted => self.text(&doc.body, true),
                PlanRedir::InProc(stmts) => self.scope(stmts),
                _ => {}
            }
        }
    }

    fn word(&mut self, word: &str) {
        self.text(word, false);
    }

    /// The text of a substitution, which runs in a subshell.
    fn script(&mut self, script: &str) {
        self.nested(script, Self::scope);
    }

    fn nested(&mut self, script: &str, visit: impl FnOnce(&mut Self, &[Stmt])) {
        if self.depth >= MAX_PARSE_DEPTH {
            return self.report("this many nested substitutions");
        }
        self.depth += 1;
        match parse_script(script) {
            Ok(stmts) => visit(self, &stmts),
            Err(e) => {
                self.issue.get_or_insert(e);
            }
        }
        self.depth -= 1;
    }

    /// Visits the expansions in a word. `literal_quotes`: here-documents, where `'` is a letter.
    fn text(&mut self, text: &str, literal_quotes: bool) {
        let bytes = text.as_bytes();
        let mut in_dq = false;
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'"' if !literal_quotes => {
                    in_dq = !in_dq;
                    i += 1;
                }
                b'\'' if !literal_quotes && !in_dq => {
                    let close = memchr::memchr(b'\'', &bytes[i + 1..]);
                    i += close.map_or(bytes.len(), |n| n + 2);
                }
                b'`' => match find_backtick_close(bytes, i) {
                    Some(end) => {
                        self.script(&unescape_backtick_body(&text[i + 1..end], in_dq));
                        i = end + 1;
                    }
                    None => i += 1,
                },
                b'$' => i = self.expansion(text, i),
                _ => i += 1,
            }
        }
    }

    /// Checks the expansion at `text[at]` and returns where it ends.
    fn expansion(&mut self, text: &str, at: usize) -> usize {
        let rest = &text[at..];
        if rest.starts_with("$((") {
            if let Ok(end) = scan_arith_end(text, at + 3) {
                self.text(&text[at + 3..end], true);
                return end;
            }
        }
        if rest.starts_with("$(") {
            return match scan_paren_body(text, at + 2) {
                Ok((inner, end)) => {
                    self.script(&inner);
                    end
                }
                Err(e) => {
                    self.issue.get_or_insert(e);
                    text.len()
                }
            };
        }
        if rest.starts_with("${") {
            let Some(end) = find_brace_close(text, at + 2) else {
                self.report("an unclosed `${`");
                return text.len();
            };
            self.param(&text[at + 2..end]);
            return end + 1;
        }
        let name = &rest[1..];
        let len = match name.bytes().next() {
            Some(b'a'..=b'z' | b'A'..=b'Z' | b'_') => name
                .bytes()
                .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
                .unwrap_or(name.len()),
            Some(b'!') => 1,
            _ => return at + 1,
        };
        self.variable(&name[..len]);
        at + 1 + len
    }

    fn variable(&mut self, name: &str) {
        let is_ordinary = ASSIGNABLE_VARIABLES.contains(&name)
            && (self.assigned.contains(name) || self.env.contains_key(OsStr::new(name)));
        if UNSUPPORTED_VARIABLES.contains(&name) && !is_ordinary {
            self.report(format!("the shell variable `${name}`"));
        }
    }

    fn param(&mut self, inner: &str) {
        let body = inner.strip_prefix(['#', '!']).unwrap_or(inner);
        let len = body
            .bytes()
            .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
            .unwrap_or(body.len());
        let (name, mut op) = body.split_at(len);
        if name.is_empty() {
            // `$#`, `${@:2}`, `${*%x}` and other one-letter parameters.
            if body == "!" {
                self.variable("!");
            }
            return self.text(body.get(1..).unwrap_or(""), true);
        }
        self.variable(name);
        if op.starts_with('[') {
            match subscript_end(op, 1) {
                Some(end) => {
                    self.text(&op[1..end - 1], false);
                    op = &op[end..];
                }
                None => return self.report(format!("`${{{inner}}}`")),
            }
        }
        let known = match op.strip_prefix('@') {
            Some(form) => matches!(form, "" | "Q" | "U" | "L" | "u"),
            None => {
                op.is_empty() || op.starts_with([':', '-', '+', '=', '?', '#', '%', '/', '^', ','])
            }
        };
        if !known {
            return self.report(format!("the expansion `${{{inner}}}`"));
        }
        self.text(op, false);
    }

    fn simple(&mut self, cmd: &SimpleCmd) {
        self.redirects(&cmd.redirects);
        let mut words: Vec<&str> = Vec::new();
        let mut has_proc_sub = false;
        for item in &cmd.items {
            match item {
                SimpleItem::Word(w) => {
                    self.word(w);
                    words.push(w);
                }
                SimpleItem::ProcSub(stmts) => {
                    has_proc_sub = true;
                    self.stmts(stmts);
                }
            }
        }
        let assigned = |w: &&str| {
            split_scalar_or_indexed_assign(w).map(|(lhs, _)| lhs.trim_end_matches('+').to_string())
        };
        let names: Vec<String> = words.iter().map_while(assigned).collect();
        let words = &words[names.len()..];
        if let Some(name) = names
            .iter()
            .find(|n| READ_ONLY_VARIABLES.contains(&n.as_str()))
        {
            self.report(format!("an assignment to the read-only variable `{name}`"));
        }
        let changes_globs = |w: &&str| w.trim_start_matches("export ").starts_with("GLOBIGNORE=");
        if cmd.items.iter().any(|item| matches!(item, SimpleItem::Word(w) if changes_globs(&w.as_str())))
        {
            self.report("the shell variable `GLOBIGNORE`");
        }
        if words.is_empty() {
            self.assigned.extend(names);
        }
        // An argument that is only known at run time stays as written, and is marked.
        let args: Vec<String> = words
            .iter()
            .map(|w| unquote_static_literal(w).unwrap_or_else(|| format!("{w}{RUN_TIME_ARG}")))
            .collect();
        if has_proc_sub && args.first().is_none_or(|name| name != "diff") {
            if let Some(name) = args.first() {
                if !name.contains(RUN_TIME_ARG) && !self.functions.contains(name.as_str()) {
                    self.proc_sub_consumers.insert(name.clone());
                }
            }
            self.report(
                "`<(...)` with a command other than `diff`; use a pipe or a temporary file",
            );
        }
        if let Some(name) = words.first().and_then(|w| unquote_static_literal(w)) {
            self.command(&name, words, &args);
        }
    }

    fn command(&mut self, name: &str, words: &[&str], args: &[String]) {
        if self.functions.contains(name) {
            if self.moves {
                self.folder_is_unknown();
            }
            return;
        }
        let rest = &args[1..];
        let only_here = FASTSH_ONLY_COMMANDS.contains(&name)
            || name == "rg" && rest.iter().any(|a| a == "--counts")
            || name == "fd" && rest.iter().any(|a| a.starts_with("--max-results"))
            || rest.iter().any(|a| {
                a.strip_prefix('@')
                    .is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()))
                    && is_builtin_name(name)
            });
        if only_here {
            self.only_here.get_or_insert_with(|| name.to_string());
        }
        if matches!(name, "rg" | "fd" | "jq") {
            self.not_in_bash.insert(name.to_string());
        }
        if UNSUPPORTED_COMMANDS.contains(&name) {
            return self.report(format!("the shell command `{name}`"));
        }
        let flag = |c: char| {
            rest.iter()
                .take_while(|a| a.starts_with(['-', '+']) && a.len() > 1)
                .any(|a| a[1..].contains(c))
        };
        match name {
            "timeout" => {
                if let Ok(call) = TimeoutCall::parse(rest) {
                    let skip = 1 + call.command_at;
                    if let Some(next) = words.get(skip).and_then(|w| unquote_static_literal(w)) {
                        self.command(&next, &words[skip..], &args[skip..]);
                    }
                }
            }
            // These start `timeout` as a program, and on PATH that name is Windows' own tool.
            "xargs" | "env" if rest.iter().any(|a| a == "timeout") => {
                self.gaps.push("timeout".to_string());
            }
            "fd" => {
                if has_builtin_gap(name, rest) {
                    self.gaps.push(name.to_string());
                }
                for template in super::search::fd_commands(rest) {
                    let program = &template[0];
                    if program == "timeout" {
                        self.report("`timeout` started by `fd`. Write `timeout N fd ...`");
                    } else if is_builtin_name(program)
                        && has_builtin_gap(program, &template[1..])
                        && (self.root.is_some() || !self.on_path(program))
                    {
                        self.report(format!(
                            "unsupported options for `{program}` started by `fd`"
                        ));
                    }
                }
            }
            "command" | "exec" | "builtin" | "time" => self.wrapped(name, words, args),
            "cd" | "pushd" | "popd" => {
                if name != "cd" && rest.iter().any(|a| a.starts_with(['+', '-'])) {
                    self.report(format!("`{name}` with options"));
                }
                let target = rest
                    .iter()
                    .find(|a| !matches!(a.as_str(), "--" | "-P" | "-L" | "-e"))
                    .filter(|a| name != "popd" && *a != "-" && !a.contains(RUN_TIME_ARG));
                self.moved = true;
                self.dir = match (self.dir.take(), target) {
                    (Some(dir), Some(to)) => {
                        Some(super::fence::resolve_arg_path(&dir, to)).filter(|p| p.is_dir())
                    }
                    _ => None,
                };
            }
            "hash" => {
                if !rest.iter().any(|a| !a.starts_with('-')) && rest != ["-r"]
                    || rest.iter().any(|a| a.starts_with('-') && a != "-r")
                {
                    self.report(format!("`hash {}`", rest.join(" ")));
                }
            }
            "umask" if UmaskCall::parse(rest).is_none() => {
                self.report(format!("`umask {}`", rest.join(" ")));
            }
            "ulimit" if ulimit_value(rest).is_none() => {
                self.report(format!("`ulimit {}`", rest.join(" ")));
            }
            "alias" => {
                let defined = rest.iter().filter_map(|a| a.split_once('='));
                self.aliases
                    .extend(defined.map(|(name, _)| name.to_string()));
            }
            "read" => {
                if let Err(e) = parse_letter_opts(rest, "adpt", "rse") {
                    self.report(format!("`read` {e}"));
                }
            }
            "mapfile" | "readarray" => {
                if let Err(e) = parse_letter_opts(rest, "dnsO", "t") {
                    self.report(format!("`{name}` {e}"));
                }
            }
            "set" => {
                if rest.is_empty() {
                    self.report("`set` without arguments; use `env`");
                }
                let mut opts = rest.iter();
                while let Some(a) = opts
                    .next()
                    .filter(|a| a.starts_with(['-', '+']) && *a != "--")
                {
                    let off = a.starts_with('+');
                    let known = a[1..]
                        .chars()
                        .all(|c| SET_LETTERS.contains(c) && !(off && c == 'B'));
                    let named = !a[1..].contains('o')
                        || opts.next().is_some_and(|n| {
                            SET_NAMES.contains(&n.as_str()) && !(off && n == "braceexpand")
                        });
                    if !known || !named {
                        self.report(format!("`set {}`", rest.join(" ")));
                        break;
                    }
                }
            }
            "shopt" => {
                let ignored = ["nullglob", "checkwinsize", "sourcepath", "progcomp"];
                let sets = matches!(rest.first().map(String::as_str), Some("-s" | "-u"));
                if !sets
                    || rest.len() < 2
                    || rest[1..].iter().any(|n| !ignored.contains(&n.as_str()))
                {
                    self.report(format!("`shopt {}`", rest.join(" ")));
                }
            }
            "trap" => {
                let signals = rest.get(1..).unwrap_or(&[]);
                let unsupported =
                    |s: &&String| matches!(s.to_ascii_uppercase().as_str(), "DEBUG" | "RETURN");
                if let Some(signal) = signals.iter().find(unsupported) {
                    self.report(format!("`trap` on {signal}"));
                } else if rest.first().is_some_and(|a| a == "-l") {
                    self.report("`trap -l`");
                } else if let (Some(body), false) = (rest.first(), signals.is_empty()) {
                    if body != "-" && body != "--" {
                        self.nested(body, Self::deferred);
                    }
                }
            }
            "declare" | "typeset" | "local" => {
                let named = rest.iter().any(|a| !a.starts_with('-'));
                if !named || "pfFrntul".chars().any(flag) {
                    self.report(format!("`{name} {}`", rest.join(" ")));
                }
                self.assign_operands(rest);
            }
            "export" if !rest.is_empty() && !"pfn".chars().any(flag) => self.assign_operands(rest),
            "export" => {
                self.report(format!("`export {}`", rest.join(" ")));
            }
            "type" => {
                let named = |a: &String| self.functions.contains(a) || self.aliases.contains(a);
                if flag('a') || flag('f') || rest.iter().any(named) {
                    self.report(format!("`type {}`; use `command -v`", rest.join(" ")));
                }
            }
            "printf" => {
                let skip = if rest.first().is_some_and(|a| a == "-v") {
                    2
                } else {
                    0
                };
                let mut operands = rest.iter().skip(skip).skip_while(|a| *a == "--");
                let format = operands.next();
                match format.and_then(|f| crate::printf::unsupported_conversion(f)) {
                    Some(c) if c == "%(" => self.report("`printf '%(...)T'`; use `date`"),
                    Some(c) => self.report(format!("`printf {c}`")),
                    None => {}
                }
            }
            "eval" => {
                let texts = words[1..].iter().map(|w| unquote_static_literal(w));
                match texts.collect::<Option<Vec<_>>>() {
                    Some(texts) => self.nested(&texts.join(" "), Self::sequence),
                    None => self.report("`eval` of text that is built at run time"),
                }
            }
            "source" | "." => self.sourced_file(words.get(1).copied()),
            _ => {
                let is_known = is_builtin_name(name)
                    || SHELL_COMMANDS.contains(&name)
                    || name.is_empty()
                    || name.contains(['/', '\\', ':', '%']);
                if !is_known && !self.on_path(name) {
                    self.missing.push(name.to_string());
                } else if is_builtin_name(name) && has_builtin_gap(name, rest) {
                    self.gaps.push(name.to_string());
                }
            }
        }
    }

    /// `command`, `builtin`, `exec` and `time`: what counts is the command after them.
    fn wrapped(&mut self, name: &str, words: &[&str], args: &[String]) {
        let mut at = 1usize;
        while let Some(flag) = args.get(at).filter(|a| a.starts_with('-') && a.len() > 1) {
            match (name, flag.as_str()) {
                (_, "--") => {
                    at += 1;
                    break;
                }
                ("command" | "time", "-p") => at += 1,
                ("command", "-v" | "-V") => {
                    if args[at..].iter().any(|a| self.aliases.contains(a)) {
                        self.report(format!("`command {flag}` of an alias"));
                    }
                    return;
                }
                _ => return self.report(format!("`{name} {flag}`")),
            }
        }
        let Some(word) = words.get(at) else {
            if name == "exec" {
                self.report("`exec` with redirections; redirect a `{ ...; }` group instead");
            }
            return;
        };
        if let Some(next) = unquote_static_literal(word) {
            // `command f` and `builtin f` do not call the function `f`.
            let hidden = matches!(name, "command" | "builtin") && self.functions.remove(&next);
            self.command(&next, &words[at..], &args[at..]);
            if hidden {
                self.functions.insert(next);
            }
        }
    }

    fn assign_operands(&mut self, args: &[String]) {
        let assigned = args.iter().filter_map(|a| a.split_once('='));
        self.assigned
            .extend(assigned.map(|(name, _)| name.trim_end_matches('+').to_string()));
    }

    fn sourced_file(&mut self, word: Option<&str>) {
        // Bound planner pre-reads so sourcing a huge or unbounded file cannot exhaust memory.
        const MAX_SOURCED_PLAN_BYTES: u64 = 1024 * 1024;
        let file = word.and_then(unquote_static_literal);
        let path = file.and_then(|f| {
            let known = super::fence::normalize_windows_path(&f).is_absolute();
            let dir = self.dir.as_deref().or(known.then_some(self.cwd))?;
            Some(super::fence::resolve_arg_path(dir, &f))
        });
        if let (Some(root), Some(path)) = (self.root, &path) {
            if super::fence::check_path_within_root(root, path).is_err() {
                return; // Blocked with its own message when the script gets there.
            }
        }
        let read_capped = |p: PathBuf| -> Option<Vec<u8>> {
            use std::io::Read as _;
            let f = std::fs::File::open(p).ok()?;
            let mut bytes = Vec::new();
            f.take(MAX_SOURCED_PLAN_BYTES + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            (bytes.len() as u64 <= MAX_SOURCED_PLAN_BYTES).then_some(bytes)
        };
        match path.and_then(read_capped) {
            Some(bytes) => {
                let text = String::from_utf8_lossy(&bytes).replace("\r\n", "\n");
                self.moves |= changes_folder(&text);
                self.nested(&text, Self::sequence);
            }
            None => self.report("`source` of a file that cannot be read before the script starts"),
        }
    }

    fn on_path(&self, name: &str) -> bool {
        runner_win::resolve_executable(OsStr::new(name), self.cwd, self.env).is_ok()
    }
}

/// Whether a literal command is neither built in nor on PATH, or is a built-in used in a way
/// that only the real program supports, or may be meant for cmd.exe.
///
/// The PATH probe walks the file system, so it runs on `spawn_blocking` to avoid blocking the
/// single-threaded `LocalSet` executor.
pub(super) async fn lacks_command(name: &str, args: &[String], cwd: &Path) -> bool {
    if is_cmd_form(name, args.iter().map(String::as_str)) || matches!(name, "egrep" | "fgrep") {
        return true;
    }
    if is_builtin_name(name) {
        return has_builtin_gap(name, args);
    }
    if name.contains(['/', '\\', ':']) {
        return false;
    }
    let name = OsString::from(name);
    let cwd = cwd.to_path_buf();
    tokio::task::spawn_blocking(move || {
        runner_win::resolve_executable(&name, &cwd, runner_win::cached_process_env_ref()).is_err()
    })
    .await
    .unwrap_or(false)
}

/// Whether a built-in would reject these arguments although the real program accepts them.
fn has_builtin_gap(name: &str, args: &[String]) -> bool {
    match name {
        "date" => crate::builtins_text::run_date_sync(args).0 != 0,
        // Numbers may come from expansions, so only the options are judged.
        "seq" => crate::builtins_text::parse_seq_args(args)
            .is_err_and(|e| e.contains("unsupported flag")),
        "sed" if sed_script_error(args).is_some() => true,
        "printf" => {
            let args = crate::printf::variable(args).map_or(args, |(_, rest)| rest);
            let mut operands = args.iter().filter(|a| *a != "--");
            operands
                .next()
                .is_some_and(|f| crate::printf::unsupported_conversion(f).is_some())
        }
        _ => check_unsupported_flag_for_fallback(name, args).is_some(),
    }
}

/// Option letters and names that `run_set` accepts.
const SET_LETTERS: &str = "euxoEThmBH";
const SET_NAMES: &[&str] = &[
    "pipefail",
    "errexit",
    "nounset",
    "xtrace",
    "posix",
    "errtrace",
    "functrace",
    "history",
    "braceexpand",
];

/// Commands the evaluator runs itself and that are not in the built-in registry.
const SHELL_COMMANDS: &[&str] = &[
    "break", "continue", "return", "exit", "read", "shift", "let", "wait", "unset", "cd", "[[",
    "eval", "source", ".", "true", "false", ":", "export", "set", "hash", "umask", "ulimit",
    "alias", "unalias",
];

/// Runs the whole script in Git Bash as a script file.
fn run_in_git_bash(
    bash: &Path,
    script: &str,
    frame: &mut PlanFrame,
    stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<i32, String> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_DELETE, FILE_SHARE_READ,
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let failed = |e: std::io::Error| format!("cannot hand the script to Git Bash: {e}");
    let temp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let (path, mut file) = {
        let mut created = None;
        for attempt in 0..16u32 {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let candidate = temp_dir.join(format!(
                "fastsh-{pid}-{}-{stamp:x}.sh",
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            // Windows removes the file when this handle closes, even if fastsh is killed.
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
                .open(&candidate)
            {
                Ok(f) => {
                    created = Some((candidate, f));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 15 => continue,
                Err(e) => return Err(failed(e)),
            }
        }
        created.ok_or_else(|| {
            failed(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "could not allocate unique temporary script path",
            ))
        })?
    };
    file.write_all(script.replace("\r\n", "\n").as_bytes())
        .map_err(failed)?;
    let args = [OsString::from(path.to_string_lossy().replace('\\', "/"))];
    let mut env = frame.build_child_env(&[]);
    let env = Arc::make_mut(&mut env);
    // `2>$null` is PowerShell's way to write `2>/dev/null`.
    if frame.get_var("null").is_none() {
        env.insert("null".into(), "/dev/null".into());
    }
    frame.stats.meta.lock().hint = Some("via Git Bash".to_string());
    let code = run_whole(bash, &args, env, frame, stdin, sink);
    drop(file);
    code
}

/// Runs the whole script in the Windows shell it was written for. An error means that nothing
/// ran and says why.
fn run_in_windows_shell(
    dialect: &Dialect,
    script: &str,
    frame: &mut PlanFrame,
    stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<i32, String> {
    let mut env = frame.build_child_env(&[]);
    let launch = route_win::launch(script, dialect, &frame.cwd, &env)?;
    Arc::make_mut(&mut env).extend(launch.extra_env.clone());
    frame.stats.meta.lock().hint = Some(launch.label.to_string());
    run_whole(&launch.program, &launch.args, &env, frame, stdin, sink)
}

/// Runs another shell with the frame's folder, input, time limit and output limits, inside the
/// same job object.
fn run_whole(
    program: &Path,
    args: &[OsString],
    env: &HashMap<OsString, OsString>,
    frame: &mut PlanFrame,
    stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<i32, String> {
    let failed = |e: std::io::Error| format!("cannot pass the input on: {e}");
    frame.stats.used_external.store(true, Ordering::Relaxed);
    let mut shared = stdin;
    let stdin_file = match shared
        .as_deref_mut()
        .map(StdinCursor::try_clone_file_for_child)
    {
        Some(Some(fh)) => {
            shared = None;
            Some(fh.map_err(failed)?)
        }
        _ => None,
    };
    workspace_cache::global().invalidate_tree(&frame.cwd);
    let code = run_streaming_external(program, args, env, stdin_file, shared, frame, sink);
    workspace_cache::global().invalidate_tree(&frame.cwd);
    code
}

// ============================================================================
// Runtime Frame, Expansion, Arithmetic, and Evaluator
// ============================================================================

#[derive(Clone, Debug)]
enum Flow {
    Next,
    Break(usize),
    Continue(usize),
    Return(i32),
    Exit(i32),
}

/// Shell state that starts empty for every script.
#[derive(Clone, Default)]
struct ShellState {
    /// Variables declared with `-i`: what is assigned to them is calculated.
    integers: HashSet<String>,
    /// Associative arrays, in insertion order.
    assoc: HashMap<String, Vec<(String, String)>>,
    /// One entry per running function: the variables its `local` hid.
    locals: Vec<Vec<(String, SavedVar)>>,
    exit_trap: Option<String>,
    err_trap: Option<String>,
    /// `set -E`: functions and subshells keep the `ERR` trap.
    errtrace: bool,
    nounset: bool,
    xtrace: bool,
    nullglob: bool,
    /// Above zero while running a command whose failure `set -e` ignores (conditions, `!`,
    /// and every part of an `&&`/`||` list except the last).
    errexit_ignored: usize,
    in_subshell: bool,
    /// The last failure came from such an ignored part.
    failure_exempt: bool,
    pipe_status: Vec<i32>,
    old_pwd: Option<PathBuf>,
    dir_stack: Vec<PathBuf>,
    /// Shown by `umask`; Windows has no such mask, so nothing else uses it.
    umask: Option<u32>,
    /// Shown by `alias`. A script does not expand them.
    aliases: BTreeMap<String, String>,
    /// Standard output goes to another program or a variable, not to the reader.
    output_is_data: bool,
    /// Arithmetic expressions being evaluated inside each other.
    arith_depth: usize,
    /// First unset variable read under `set -u` since the last check.
    unbound: std::cell::RefCell<Option<String>>,
}

#[derive(Clone, Default)]
struct SavedVar {
    value: Option<String>,
    array: Option<BTreeMap<usize, String>>,
    assoc: Option<Vec<(String, String)>>,
    exported: bool,
}

#[derive(Clone)]
struct PlanFrame {
    state: ShellState,
    cwd: PathBuf,
    /// Shared until a part of the script exports something.
    env: Arc<HashMap<OsString, OsString>>,
    vars: HashMap<String, String>,
    exported: HashSet<String>,
    arrays: HashMap<String, BTreeMap<usize, String>>,
    functions: HashMap<String, Vec<Stmt>>,
    positional: Vec<String>,
    last_status: i32,
    pipefail: bool,
    errexit: bool,
    call_depth: usize,
    cmd_subst_count: usize,
    loop_depth: usize,
    root: Option<PathBuf>,
    allowed_read_files: Vec<PathBuf>,
    stats: Arc<ExecStats>,
    parent_abort_flags: Vec<Arc<AtomicBool>>,
    abort_event: Option<Arc<OwnedHandle>>,
    deadline: Option<Instant>,
    session: Option<SessionRuntime>,
}

impl PlanFrame {
    fn get_var(&self, name: &str) -> Option<String> {
        match name {
            "?" => return Some(self.last_status.to_string()),
            "#" => return Some(self.positional.len().to_string()),
            "*" => return Some(self.positional.join(&self.ifs_joiner())),
            "@" => return Some(self.positional.join(" ")),
            "$" | "BASHPID" => return Some(std::process::id().to_string()),
            "-" => {
                let mut flags = String::from("hB");
                for (on, flag) in [
                    (self.errexit, 'e'),
                    (self.state.nounset, 'u'),
                    (self.state.xtrace, 'x'),
                ] {
                    if on {
                        flags.push(flag);
                    }
                }
                return Some(flags);
            }
            "PIPESTATUS" => return self.state.pipe_status.first().map(i32::to_string),
            _ => {}
        }
        if name.starts_with(|c: char| c.is_ascii_digit()) {
            return match name.parse::<usize>() {
                Ok(0) => Some("fastsh".to_string()),
                Ok(idx) => self.positional.get(idx - 1).cloned(),
                Err(_) => None,
            };
        }
        if let Some(entries) = self.state.assoc.get(name) {
            return entries
                .iter()
                .find(|(k, _)| k == "0")
                .map(|(_, v)| v.clone());
        }
        if let Some(arr) = self.arrays.get(name) {
            return arr.get(&0).cloned();
        }
        // Shell locals are strictly case-sensitive (`X` and `x` never alias each other).
        if let Some(v) = self.vars.get(name) {
            return Some(v.clone());
        }
        match name {
            "PWD" => return Some(self.cwd.display().to_string()),
            "OLDPWD" => return self.state.old_pwd.as_ref().map(|p| p.display().to_string()),
            "RANDOM" => {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as u64);
                let mixed = (nanos ^ (nanos >> 17)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                return Some((mixed >> 49).to_string());
            }
            "IFS" => return Some(" \t\n".to_string()),
            _ => {}
        }
        if let Some(key) = self.env_key(name) {
            return self.env.get(&key).map(|v| v.to_string_lossy().into_owned());
        }
        match name {
            "HOME" => self.get_var("USERPROFILE"),
            _ => None,
        }
    }

    /// The separators of an explicitly assigned `IFS`; `None` means the default whitespace.
    fn custom_ifs(&self) -> Option<&str> {
        self.vars.get("IFS").map(String::as_str)
    }

    /// What `$*` and `${a[*]}` put between elements.
    fn ifs_joiner(&self) -> String {
        match self.custom_ifs() {
            Some(ifs) => ifs.chars().next().map(String::from).unwrap_or_default(),
            None => " ".to_string(),
        }
    }

    /// The elements of an array as `(subscript, value)`; a plain variable counts as element 0.
    fn array_elements(&self, name: &str) -> Vec<(String, String)> {
        if name == "PIPESTATUS" {
            let statuses = self.state.pipe_status.iter().enumerate();
            return statuses
                .map(|(i, s)| (i.to_string(), s.to_string()))
                .collect();
        }
        if let Some(entries) = self.state.assoc.get(name) {
            return entries.clone();
        }
        if let Some(arr) = self.arrays.get(name) {
            return arr
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect();
        }
        let scalar = self.get_var(name).map(|v| ("0".to_string(), v));
        scalar.into_iter().collect()
    }

    fn save_var(&self, name: &str) -> SavedVar {
        SavedVar {
            value: self.vars.get(name).cloned(),
            array: self.arrays.get(name).cloned(),
            assoc: self.state.assoc.get(name).cloned(),
            exported: self.exported.contains(name),
        }
    }

    fn restore_var(&mut self, name: &str, saved: SavedVar) {
        self.arrays.remove(name);
        self.state.assoc.remove(name);
        match saved.value {
            Some(v) if self.vars.get(name) != Some(&v) => self.set_var(name, v),
            Some(_) => {}
            None => {
                self.vars.remove(name);
            }
        }
        if let Some(arr) = saved.array {
            self.arrays.insert(name.to_string(), arr);
        }
        if let Some(entries) = saved.assoc {
            self.state.assoc.insert(name.to_string(), entries);
        }
        if !saved.exported {
            self.exported.remove(name);
        }
    }

    /// The environment entry that shell name `name` stands for. Windows compares environment
    /// names without case, but a shell does not: `path` is an ordinary variable next to `PATH`.
    /// The well-known Windows names are visible in upper case only, as in Git Bash.
    fn env_key(&self, name: &str) -> Option<OsString> {
        let upper = name.to_ascii_uppercase();
        if Self::is_canonical_win_env(&upper) {
            if name != upper {
                return None;
            }
            return self
                .env
                .keys()
                .find(|k| k.to_string_lossy().eq_ignore_ascii_case(name))
                .cloned();
        }
        let key = OsStr::new(name);
        if self.env.contains_key(key) {
            return Some(key.to_os_string());
        }
        // `run_batch` offers a job's output as `$OUT_<id>` and `$FILE_<id>` in any case.
        if !upper.starts_with("OUT_") && !upper.starts_with("FILE_") {
            return None;
        }
        let same = |k: &&OsString| k.to_string_lossy().eq_ignore_ascii_case(name);
        self.env.keys().find(same).cloned()
    }

    /// Whether giving a child `name` would overwrite a differently spelled variable it needs.
    fn env_name_clashes(&self, name: &str) -> bool {
        self.env_key(name).is_none()
            && self
                .env
                .keys()
                .any(|k| k.to_string_lossy().eq_ignore_ascii_case(name))
    }

    fn is_canonical_win_env(name: &str) -> bool {
        matches!(
            name,
            "PATH"
                | "PATHEXT"
                | "TEMP"
                | "TMP"
                | "COMSPEC"
                | "SYSTEMROOT"
                | "SYSTEMDRIVE"
                | "WINDIR"
                | "USERPROFILE"
                | "APPDATA"
                | "LOCALAPPDATA"
                | "HOMEDRIVE"
                | "HOMEPATH"
        )
    }

    fn is_exported_exact(&self, name: &str) -> bool {
        self.exported.contains(name) || self.env_key(name).is_some()
    }

    fn write_env_ci(&mut self, name: &str, val: &str) {
        if self.env_name_clashes(name) {
            return;
        }
        let stale: Vec<OsString> = self
            .env
            .keys()
            .filter(|k| k.to_string_lossy().eq_ignore_ascii_case(name))
            .cloned()
            .collect();
        let env = Arc::make_mut(&mut self.env);
        for k in stale {
            env.remove(&k);
        }
        env.insert(OsString::from(name), OsString::from(&*to_native_env_value(name, val)));
    }

    fn set_var(&mut self, name: &str, val: String) {
        // In Bash, assigning `a=wow` to an existing indexed array updates element 0 while
        // preserving all other indices (`a=(one two); a=wow` -> `${a[@]}` is `wow two`).
        if let Some(arr) = self.arrays.get_mut(name) {
            arr.insert(0, val.clone());
        }
        self.vars.insert(name.to_string(), val.clone());
        if self.is_exported_exact(name) {
            self.write_env_ci(name, &val);
        }
    }

    fn export_var(&mut self, name: &str, val: Option<String>) {
        self.exported.insert(name.to_string());
        if let Some(v) = val {
            if let Some(arr) = self.arrays.get_mut(name) {
                arr.insert(0, v.clone());
            }
            self.vars.insert(name.to_string(), v.clone());
            self.write_env_ci(name, &v);
        } else if let Some(existing) = self.get_var(name) {
            self.write_env_ci(name, &existing);
        }
    }

    fn unset_var(&mut self, name: &str) {
        self.arrays.remove(name);
        self.state.assoc.remove(name);
        self.vars.remove(name);
        self.exported.remove(name);
        if let Some(key) = self.env_key(name) {
            Arc::make_mut(&mut self.env).remove(&key);
        }
    }

    fn set_array(&mut self, name: &str, elems: Vec<String>) {
        let mut map = BTreeMap::new();
        for (i, e) in elems.into_iter().enumerate() {
            map.insert(i, e);
        }
        if let Some(first) = map.get(&0).cloned() {
            self.vars.insert(name.to_string(), first.clone());
            if self.is_exported_exact(name) {
                self.write_env_ci(name, &first);
            }
        } else {
            self.vars.remove(name);
        }
        self.arrays.insert(name.to_string(), map);
    }

    fn set_array_elem(&mut self, name: &str, idx: usize, val: String) {
        // In Bash, converting scalar `a=foo` (including an inherited env var) into an array
        // via `a[3]=bar` preserves the prior visible scalar value at index 0 (`a[0]=foo`, `a[3]=bar`).
        if !self.arrays.contains_key(name) {
            let mut map = BTreeMap::new();
            if let Some(existing_scalar) = self.get_var(name) {
                map.insert(0, existing_scalar);
            }
            self.arrays.insert(name.to_string(), map);
        }
        let entry = self.arrays.get_mut(name).unwrap();
        entry.insert(idx, val.clone());
        if idx == 0 {
            self.vars.insert(name.to_string(), val.clone());
            if self.is_exported_exact(name) {
                self.write_env_ci(name, &val);
            }
        }
    }

    fn build_child_env(
        &self,
        local_overrides: &[(&str, String)],
    ) -> Arc<HashMap<OsString, OsString>> {
        let mut shared = self.env.clone();
        if local_overrides.is_empty() {
            return shared;
        }
        let child_env = Arc::make_mut(&mut shared);
        for (lhs, v) in local_overrides {
            if self.env_name_clashes(lhs) {
                continue;
            }
            let stale: Vec<OsString> = child_env
                .keys()
                .filter(|k| k.to_string_lossy().eq_ignore_ascii_case(lhs))
                .cloned()
                .collect();
            for k in stale {
                child_env.remove(&k);
            }
            child_env.insert(OsString::from(lhs), OsString::from(&*to_native_env_value(lhs, v)));
        }
        shared
    }

    /// A subshell keeps variables and functions but not the traps of its parent.
    fn enter_subshell(&mut self) {
        self.state.in_subshell = true;
        self.state.exit_trap = None;
        if !self.state.errtrace {
            self.state.err_trap = None;
        }
    }

    /// A failed `$((...))` ends a subshell. The main script goes on with the next command.
    fn after_failed_arithmetic(&mut self) -> Flow {
        self.last_status = 1;
        if self.state.in_subshell {
            Flow::Exit(1)
        } else {
            Flow::Next
        }
    }

    fn finish_with(&mut self, flow: &Flow) {
        if let Flow::Exit(c) | Flow::Return(c) = flow {
            self.last_status = *c;
        }
    }

    fn all_abort_flags(&self) -> Vec<Arc<AtomicBool>> {
        let mut flags = self.parent_abort_flags.clone();
        flags.push(self.stats.abort_flag.clone());
        flags
    }

    fn is_aborted(&self) -> bool {
        if self.stats.abort_flag.load(Ordering::Acquire) {
            return true;
        }
        if self
            .parent_abort_flags
            .iter()
            .any(|f| f.load(Ordering::Acquire))
        {
            self.stats.abort_flag.store(true, Ordering::SeqCst);
            if let Some(ref ev) = self.abort_event {
                runner_win::signal_event(ev);
            }
            return true;
        }
        if let Some(dl) = self.deadline {
            if Instant::now() >= dl {
                self.stats.timed_out.store(true, Ordering::Release);
                self.stats.abort_flag.store(true, Ordering::SeqCst);
                if let Some(ref ev) = self.abort_event {
                    runner_win::signal_event(ev);
                }
                return true;
            }
        }
        false
    }

    fn exec_ctx(&self) -> ExecCtx {
        ExecCtx {
            stats: self.stats.clone(),
            root: self.root.clone(),
            abort_event: self.abort_event.clone(),
            allowed_read_files: Arc::new(self.allowed_read_files.clone()),
        }
    }
}

/// Tracks per-writer command failure and shared redirect-scope diagnostic on a redirected file.
struct FdWriteErr {
    /// Private to ONE command writer (forked per concurrent pipeline stage or `<(...)` producer)
    /// so sibling stages never steal each other's failure attribution.
    cmd_err: Mutex<Option<String>>,
    /// Shared across all forked writers targeting the same opened `FdDest::File`, so
    /// `eval_with_redirects` always reports the first error on that fd to `parent_sink`.
    scope_err: Arc<Mutex<Option<String>>>,
}

impl FdWriteErr {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cmd_err: Mutex::new(None),
            scope_err: Arc::new(Mutex::new(None)),
        })
    }

    fn fork_writer(&self) -> Arc<Self> {
        Arc::new(Self {
            cmd_err: Mutex::new(None),
            scope_err: self.scope_err.clone(),
        })
    }

    fn same_scope(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.scope_err, &other.scope_err)
    }

    fn has_cmd_err(&self) -> bool {
        self.cmd_err
            .lock()
            .unwrap_or_else(|x| x.into_inner())
            .is_some()
    }

    fn record(&self, msg: String) {
        {
            let mut slot = self.cmd_err.lock().unwrap_or_else(|x| x.into_inner());
            if slot.is_none() {
                *slot = Some(msg.clone());
            }
        }
        {
            let mut slot = self.scope_err.lock().unwrap_or_else(|x| x.into_inner());
            if slot.is_none() {
                *slot = Some(msg);
            }
        }
    }

    fn take_cmd_err(&self) -> Option<String> {
        self.cmd_err
            .lock()
            .unwrap_or_else(|x| x.into_inner())
            .take()
    }

    fn clear_scope_err(&self) {
        let _ = self
            .scope_err
            .lock()
            .unwrap_or_else(|x| x.into_inner())
            .take();
    }

    fn take_scope_err(&self) -> Option<String> {
        self.scope_err
            .lock()
            .unwrap_or_else(|x| x.into_inner())
            .take()
    }
}

struct ResolvedFdChannel {
    cb: Option<LeafChunkCb>,
    file: Option<Arc<Mutex<std::fs::File>>>,
    append_file_id: Option<(u32, u64)>,
    write_err: Option<Arc<FdWriteErr>>,
}

/// Bytes discarded beyond the capture cap (`[stdout, stderr]`), shared by every buffer that
/// feeds the same outer capture so the script reports one total.
#[derive(Default)]
struct CaptureDrops([AtomicU64; 2]);

impl CaptureDrops {
    fn add(&self, stream: usize, bytes: u64) {
        if bytes > 0 {
            self.0[stream].fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn get(&self, stream: usize) -> u64 {
        self.0[stream].load(Ordering::Relaxed)
    }
}

/// Runs a word expansion with the statement's stdin readable by its `$(...)` commands, then
/// hands back whatever they left unread.
fn lend_stdin<T>(
    stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
    expand: impl FnOnce(&mut OutputBuf) -> T,
) -> T {
    let Some(cursor) = stdin else {
        return expand(sink);
    };
    let lent = std::mem::replace(cursor, StdinCursor::new(Vec::new()));
    let outer = sink.subst_stdin.replace(lent);
    let res = expand(sink);
    if let Some(rest) = std::mem::replace(&mut sink.subst_stdin, outer) {
        *cursor = rest;
    }
    res
}

/// The output of a whole script, kept as usual and copied to the tap as it arrives.
struct TappedCapture {
    streams: Arc<[Mutex<Vec<u8>>; 2]>,
    tap: OutputTap,
}

impl TappedCapture {
    /// A sink whose nested commands stream into this capture, as they do in a session.
    fn open(tap: OutputTap, max_bytes: usize) -> (Self, OutputBuf) {
        let streams: Arc<[Mutex<Vec<u8>>; 2]> = Arc::default();
        let drops = Arc::new(CaptureDrops::default());
        let writer = |stream: usize| -> Option<LeafChunkCb> {
            let (streams, drops, tap) = (streams.clone(), drops.clone(), tap.clone());
            Some(Arc::new(move |chunk: &[u8]| {
                let mut kept = streams[stream].lock().unwrap_or_else(|e| e.into_inner());
                let take = chunk.len().min(max_bytes.saturating_sub(kept.len()));
                kept.extend_from_slice(&chunk[..take]);
                drops.add(stream, (chunk.len() - take) as u64);
                tap.send(if stream == 0 { Stream::Stdout } else { Stream::Stderr }, chunk);
            }))
        };
        let mut sink = OutputBuf::new(max_bytes, writer(0), writer(1));
        sink.drops = drops;
        (Self { streams, tap }, sink)
    }

    /// Moves what was kept into `sink`, which buffers by itself from here on.
    fn close(self, sink: &mut OutputBuf) -> OutputTap {
        let take = |i: usize| {
            std::mem::take(&mut *self.streams[i].lock().unwrap_or_else(|e| e.into_inner()))
        };
        (sink.stdout, sink.stderr) = (take(0), take(1));
        (sink.live_stdout, sink.live_stderr) = (None, None);
        self.tap
    }
}

struct OutputBuf {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    max_bytes: usize,
    drops: Arc<CaptureDrops>,
    /// Stdin of the statement whose words are being expanded, for `$(...)` (see [`lend_stdin`]).
    subst_stdin: Option<StdinCursor>,
    live_stdout: Option<LeafChunkCb>,
    live_stderr: Option<LeafChunkCb>,
    stdout_file: Option<Arc<Mutex<std::fs::File>>>,
    stderr_file: Option<Arc<Mutex<std::fs::File>>>,
    stdout_append_file_id: Option<(u32, u64)>,
    stderr_append_file_id: Option<(u32, u64)>,
    stdout_write_err: Option<Arc<FdWriteErr>>,
    stderr_write_err: Option<Arc<FdWriteErr>>,
}

impl OutputBuf {
    fn new(
        max_bytes: usize,
        live_stdout: Option<LeafChunkCb>,
        live_stderr: Option<LeafChunkCb>,
    ) -> Self {
        Self {
            stdout: Vec::new(),
            stderr: Vec::new(),
            max_bytes,
            drops: Arc::default(),
            subst_stdin: None,
            live_stdout,
            live_stderr,
            stdout_file: None,
            stderr_file: None,
            stdout_append_file_id: None,
            stderr_append_file_id: None,
            stdout_write_err: None,
            stderr_write_err: None,
        }
    }

    /// Forks an independent per-writer stderr channel sharing the same underlying OS file handle
    /// and `scope_err`, so concurrent pipeline stages, `<(...)` producers, and `$(...)`
    /// substitutions preserve append identity and never steal each other's write failures.
    fn fork_stderr_channel(&self) -> ResolvedFdChannel {
        if let (Some(ref fh), Some(ref err)) = (&self.stderr_file, &self.stderr_write_err) {
            let forked = err.fork_writer();
            let cb = make_file_write_cb(fh, &forked);
            ResolvedFdChannel {
                cb: Some(cb),
                file: Some(fh.clone()),
                append_file_id: self.stderr_append_file_id,
                write_err: Some(forked),
            }
        } else {
            ResolvedFdChannel {
                cb: self.live_stderr.clone(),
                file: self.stderr_file.clone(),
                append_file_id: self.stderr_append_file_id,
                write_err: self.stderr_write_err.clone(),
            }
        }
    }

    fn fork_stdout_channel(&self) -> ResolvedFdChannel {
        if let (Some(ref fh), Some(ref err)) = (&self.stdout_file, &self.stdout_write_err) {
            let forked = err.fork_writer();
            let cb = make_file_write_cb(fh, &forked);
            ResolvedFdChannel {
                cb: Some(cb),
                file: Some(fh.clone()),
                append_file_id: self.stdout_append_file_id,
                write_err: Some(forked),
            }
        } else {
            ResolvedFdChannel {
                cb: self.live_stdout.clone(),
                file: self.stdout_file.clone(),
                append_file_id: self.stdout_append_file_id,
                write_err: self.stdout_write_err.clone(),
            }
        }
    }

    fn take_stdout_write_err(&self) -> Option<(String, bool)> {
        let out_slot = self.stdout_write_err.as_ref()?;
        let msg = out_slot.take_cmd_err()?;
        let same_as_err = self
            .stderr_write_err
            .as_ref()
            .is_some_and(|e| out_slot.same_scope(e));
        if !same_as_err {
            out_slot.clear_scope_err();
        }
        Some((msg, same_as_err))
    }

    fn take_stderr_write_err(&self) -> Option<String> {
        self.stderr_write_err.as_ref()?.take_cmd_err()
    }

    /// Counts this buffer's discarded bytes toward `parent`'s capture.
    fn sharing_drops(mut self, parent: &OutputBuf) -> Self {
        self.drops = parent.drops.clone();
        self
    }

    fn from_session(max_bytes: usize, live: LiveOutputFn) -> Self {
        let out_cb = live.clone();
        let err_cb = live;
        Self::new(
            max_bytes,
            Some(Arc::new(move |chunk: &[u8]| (out_cb)(chunk, false))),
            Some(Arc::new(move |chunk: &[u8]| (err_cb)(chunk, true))),
        )
    }

    fn push_stdout(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(ref cb) = self.live_stdout {
            cb(data);
            return;
        }
        if self.stdout.len().saturating_add(data.len()) > self.max_bytes {
            let rem = self.max_bytes.saturating_sub(self.stdout.len());
            self.drops.add(0, (data.len() - rem) as u64);
            self.stdout.extend_from_slice(&data[..rem]);
        } else {
            self.stdout.extend_from_slice(data);
        }
    }

    fn push_stderr(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(ref cb) = self.live_stderr {
            cb(data);
            return;
        }
        if self.stderr.len().saturating_add(data.len()) > self.max_bytes {
            let rem = self.max_bytes.saturating_sub(self.stderr.len());
            self.drops.add(1, (data.len() - rem) as u64);
            self.stderr.extend_from_slice(&data[..rem]);
        } else {
            self.stderr.extend_from_slice(data);
        }
    }
}

fn file_identity(file: &std::fs::File) -> Option<(u32, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
    if ok == 0 {
        return None;
    }
    let idx = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Some((info.dwVolumeSerialNumber, idx))
}

enum ReadLineRes {
    Line { text: String, hit_eof: bool },
    Eof,
    Aborted,
    IoErr(std::io::Error),
}

enum StdinCursor {
    Memory {
        data: Vec<u8>,
        pos: usize,
    },
    Channel {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        pos: usize,
        scan_pos: usize,
        eof: bool,
    },
    File {
        file: std::fs::File,
        file_id: Option<(u32, u64)>,
        buf: Vec<u8>,
        pos: usize,
        scan_pos: usize,
        eof: bool,
    },
    /// The CLI's own piped stdin while nothing has arrived yet. It is only touched once a
    /// command wants input.
    Late(ShellPipeReader),
}

/// How long a command that reads stdin waits for the first byte of an idle CLI pipe.
const LATE_STDIN_WAIT: Duration = Duration::from_secs(10);

/// Waits for input on a still idle CLI pipe before a command reads it, and reports on stderr
/// when nothing arrives. Commands with `optional` input only look whether some is there.
fn settle_late_stdin(
    stdin: &mut StdinCursor,
    optional: bool,
    frame: &PlanFrame,
    sink: &mut OutputBuf,
) {
    let StdinCursor::Late(reader) = &*stdin else {
        return;
    };
    let limit = if optional {
        Duration::from_millis(5)
    } else {
        LATE_STDIN_WAIT
    };
    let start = Instant::now();
    let mut pause = Duration::from_millis(1);
    let ready = loop {
        if pipe_has_input_or_eof(reader) {
            break true;
        }
        if start.elapsed() >= limit || frame.is_aborted() {
            break false;
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(20));
    };
    if ready {
        let reader = reader.clone();
        *stdin = StdinCursor::from_shell_reader(reader);
    } else if !optional && !frame.is_aborted() {
        *stdin = StdinCursor::new(Vec::new());
        sink.push_stderr(
            format!(
                "[fastsh: no input arrived on stdin within {} s, so it was treated as empty; use --stdin to wait for as long as it takes or --no-stdin to skip waiting]\n",
                LATE_STDIN_WAIT.as_secs()
            )
            .as_bytes(),
        );
    }
}

impl StdinCursor {
    /// Hands the whole input over, leaving an empty cursor behind.
    fn take(&mut self) -> Self {
        std::mem::replace(self, Self::new(Vec::new()))
    }

    /// The unread rest of an input after a program used part of it.
    fn from_rest(rest: Vec<u8>, rx: Option<std::sync::mpsc::Receiver<Vec<u8>>>) -> Self {
        match rx {
            None => Self::new(rest),
            Some(rx) => Self::Channel {
                rx,
                buf: rest,
                pos: 0,
                scan_pos: 0,
                eof: false,
            },
        }
    }

    fn new(data: Vec<u8>) -> Self {
        Self::Memory { data, pos: 0 }
    }

    fn from_channel(rx: std::sync::mpsc::Receiver<Vec<u8>>) -> Self {
        Self::Channel {
            rx,
            buf: Vec::new(),
            pos: 0,
            scan_pos: 0,
            eof: false,
        }
    }

    /// Wraps the CLI's forwarded stdin. A regular file keeps its shared OS offset; a pipe is
    /// drained by a detached reader so `read` stays responsive to timeouts and cancellation.
    fn from_shell_reader(reader: ShellPipeReader) -> Self {
        let mut reader = match reader {
            ShellPipeReader::StdFile(file) => return Self::from_file(file),
            other => other,
        };
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(16);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) if tx.send(buf[..n].to_vec()).is_err() => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });
        Self::from_channel(rx)
    }

    fn from_file(file: std::fs::File) -> Self {
        let file_id = file_identity(&file);
        Self::File {
            file,
            file_id,
            buf: Vec::new(),
            pos: 0,
            scan_pos: 0,
            eof: false,
        }
    }

    fn file_id(&self) -> Option<(u32, u64)> {
        match self {
            Self::File { file_id, .. } => *file_id,
            _ => None,
        }
    }

    /// Seeks any buffered unread `read` bytes back onto the shared OS `File` handle so that
    /// subsequent consumers (`{ read x | cat; cat; } <file`, `{ read x; cat; } <file`) resume
    /// from the exact byte after what was consumed.
    fn rewind_unread_file_bytes(&mut self) -> std::io::Result<()> {
        if let Self::File {
            file,
            buf,
            pos,
            scan_pos,
            eof,
            ..
        } = self
        {
            if *pos < buf.len() {
                let unread = (buf.len() - *pos) as i64;
                file.seek(SeekFrom::Current(-unread))?;
            }
            buf.clear();
            *pos = 0;
            *scan_pos = 0;
            *eof = false;
        }
        Ok(())
    }

    /// Rewinds any buffered unread bytes back onto the shared OS `File` handle and returns a
    /// duplicated handle sharing the exact kernel file offset for direct child/built-in I/O.
    fn try_clone_file_for_child(&mut self) -> Option<Result<std::fs::File, std::io::Error>> {
        // A program inherits the idle CLI pipe itself, so it starts at once and still gets
        // whatever arrives later.
        if let Self::Late(ShellPipeReader::OsPipe(pipe)) = self {
            let handle = pipe.try_clone();
            return Some(handle.map(|p| std::fs::File::from(OwnedHandleStd::from(p))));
        }
        if !matches!(self, Self::File { .. }) {
            return None;
        }
        if let Err(e) = self.rewind_unread_file_bytes() {
            return Some(Err(e));
        }
        match self {
            Self::File { file, .. } => Some(file.try_clone()),
            _ => None,
        }
    }

    /// Reads up to the next `delim`, which is not part of the returned text.
    fn read_line<F: Fn() -> bool>(&mut self, delim: u8, is_aborted: F) -> ReadLineRes {
        let decode = |bytes: &[u8]| -> String {
            let text = String::from_utf8_lossy(bytes);
            if delim == b'\n' {
                text.trim_end_matches('\r').to_string()
            } else {
                text.into_owned()
            }
        };
        match self {
            Self::Late(_) => ReadLineRes::Eof,
            Self::Memory { data, pos } => {
                if is_aborted() {
                    return ReadLineRes::Aborted;
                }
                if *pos >= data.len() {
                    return ReadLineRes::Eof;
                }
                let start = *pos;
                let (end, hit_eof) = match memchr::memchr(delim, &data[start..]) {
                    Some(rel) => {
                        let e = start + rel;
                        *pos = e + 1;
                        (e, false)
                    }
                    None => {
                        *pos = data.len();
                        (data.len(), true)
                    }
                };
                ReadLineRes::Line {
                    text: decode(&data[start..end]),
                    hit_eof,
                }
            }
            Self::Channel {
                rx,
                buf,
                pos,
                scan_pos,
                eof,
            } => loop {
                if is_aborted() {
                    return ReadLineRes::Aborted;
                }
                if let Some(rel_nl) = memchr::memchr(delim, &buf[*scan_pos..]) {
                    let start = *pos;
                    let end = *scan_pos + rel_nl;
                    *pos = end + 1;
                    *scan_pos = *pos;
                    return ReadLineRes::Line {
                        text: decode(&buf[start..end]),
                        hit_eof: false,
                    };
                }
                *scan_pos = buf.len();
                if *eof {
                    if *pos >= buf.len() {
                        return ReadLineRes::Eof;
                    }
                    let start = *pos;
                    *pos = buf.len();
                    *scan_pos = *pos;
                    return ReadLineRes::Line {
                        text: decode(&buf[start..]),
                        hit_eof: true,
                    };
                }
                match rx.recv_timeout(Duration::from_millis(20)) {
                    Ok(chunk) => {
                        if *pos > 0 {
                            let shift = *pos;
                            buf.drain(..shift);
                            *pos = 0;
                            *scan_pos = scan_pos.saturating_sub(shift);
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        *eof = true;
                    }
                }
            },
            Self::File {
                file,
                buf,
                pos,
                scan_pos,
                eof,
                ..
            } => {
                let mut chunk = [0u8; 65536];
                loop {
                    if is_aborted() {
                        return ReadLineRes::Aborted;
                    }
                    if let Some(rel_nl) = memchr::memchr(delim, &buf[*scan_pos..]) {
                        let start = *pos;
                        let end = *scan_pos + rel_nl;
                        *pos = end + 1;
                        *scan_pos = *pos;
                        return ReadLineRes::Line {
                            text: decode(&buf[start..end]),
                            hit_eof: false,
                        };
                    }
                    *scan_pos = buf.len();
                    if *eof {
                        if *pos >= buf.len() {
                            return ReadLineRes::Eof;
                        }
                        let start = *pos;
                        *pos = buf.len();
                        *scan_pos = *pos;
                        return ReadLineRes::Line {
                            text: decode(&buf[start..]),
                            hit_eof: true,
                        };
                    }
                    match file.read(&mut chunk) {
                        Ok(0) => {
                            *eof = true;
                        }
                        Ok(n) => {
                            if *pos > 0 {
                                let shift = *pos;
                                buf.drain(..shift);
                                *pos = 0;
                                *scan_pos = scan_pos.saturating_sub(shift);
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        Err(e) => return ReadLineRes::IoErr(e),
                    }
                }
            }
        }
    }

    fn take_stream_parts(&mut self) -> (Vec<u8>, Option<std::sync::mpsc::Receiver<Vec<u8>>>) {
        match self {
            Self::Memory { data, pos } => {
                let prefix = if *pos < data.len() {
                    let out = data[*pos..].to_vec();
                    *pos = data.len();
                    out
                } else {
                    Vec::new()
                };
                (prefix, None)
            }
            Self::Channel {
                rx,
                buf,
                pos,
                scan_pos,
                eof,
            } => {
                let prefix = if *pos < buf.len() {
                    let out = buf[*pos..].to_vec();
                    *pos = buf.len();
                    *scan_pos = *pos;
                    out
                } else {
                    Vec::new()
                };
                if *eof {
                    (prefix, None)
                } else {
                    let (_dummy_tx, dummy_rx) = std::sync::mpsc::channel();
                    let real_rx = std::mem::replace(rx, dummy_rx);
                    *eof = true;
                    (prefix, Some(real_rx))
                }
            }
            Self::File { .. } | Self::Late(_) => (Vec::new(), None),
        }
    }
}

impl Drop for StdinCursor {
    fn drop(&mut self) {
        let _ = self.rewind_unread_file_bytes();
    }
}

// ============================================================================
// Word / Parameter / Arithmetic / Glob Expansion
// ============================================================================

fn expand_unquoted_heredoc(
    body: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<String, String> {
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = String::with_capacity(len);
    while i < len {
        let b = bytes[i];
        if b == b'\\' && i + 1 < len {
            let next = bytes[i + 1];
            if matches!(next, b'$' | b'`' | b'\\') {
                out.push(next as char);
                i += 2;
                continue;
            }
            if next == b'\n' {
                i += 2;
                continue;
            }
            out.push('\\');
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"$((") {
            let end = scan_arith_end(body, i + 3)?;
            let val = eval_arith(&body[i + 3..end - 2], frame, sink)?;
            out.push_str(&val.to_string());
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"$(") {
            let (inner, end) = scan_paren_body(body, i + 2)?;
            let captured = eval_cmd_subst(&inner, frame, sink)?;
            out.push_str(&captured);
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"${") {
            let end = find_brace_close(body, i + 2)
                .ok_or_else(|| "shell parse error: unclosed `${` in heredoc".to_string())?;
            let val = eval_param_expr(&body[i + 2..end], frame, sink)?.join(" ");
            out.push_str(&val);
            i = end + 1;
            continue;
        }
        if b == b'$' && i + 1 < len {
            let (val, next_i) = eval_simple_dollar(body, i + 1, frame);
            out.push_str(&val);
            i = next_i;
            continue;
        }
        let ch = body[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn eval_simple_dollar(s: &str, start: usize, frame: &PlanFrame) -> (String, usize) {
    let bytes = s.as_bytes();
    if start >= bytes.len() {
        return ("$".to_string(), start);
    }
    let first = bytes[start];
    if matches!(first, b'?' | b'#' | b'@' | b'*' | b'$' | b'!' | b'-') {
        let k = (first as char).to_string();
        return (frame.get_var(&k).unwrap_or_default(), start + 1);
    }
    let read = |name: &str| {
        frame.get_var(name).unwrap_or_else(|| {
            if frame.state.nounset {
                let mut slot = frame.state.unbound.borrow_mut();
                slot.get_or_insert_with(|| name.to_string());
            }
            String::new()
        })
    };
    if first.is_ascii_digit() {
        return (read(&s[start..=start]), start + 1);
    }
    if first.is_ascii_alphabetic() || first == b'_' {
        let mut end = start + 1;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        return (read(&s[start..end]), end);
    }
    ("$".to_string(), start)
}

enum ParamOutcome<'a> {
    /// Single scalar value (or joined `${arr[*]}` / `$*`).
    Scalar(String),
    /// Multi-element `@` expansion (`${arr[@]}` or `${@}`): splits into separate quoted fields
    /// even inside double quotes (POSIX 2.5.2), and yields 0 fields when empty inside `"..."`.
    Elements(Vec<String>),
    /// Raw sub-word (`:-`, `-`, `:+`, `+`) to expand recursively in the caller's exact quoting
    /// and splitting context so quotes inside `${var:-"[x]"fi*}` or `${var:-" orig"}` survive.
    Word(&'a str),
}

fn eval_param_expr(
    expr: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<Vec<String>, String> {
    match eval_param_outcome(expr, frame, sink)? {
        ParamOutcome::Scalar(v) => Ok(vec![v]),
        ParamOutcome::Elements(vals) => Ok(vals),
        ParamOutcome::Word(sub_word) => Ok(vec![expand_word_scalar(sub_word, frame, sink)?]),
    }
}

/// Marks an expansion error that ends the script with status 1, as `set -u` and `${x:?}` do.
const FATAL_EXPANSION_PREFIX: &str = "__FASTSH_FATAL_EXPANSION__:";

fn check_unbound(frame: &PlanFrame) -> Result<(), String> {
    match frame.state.unbound.borrow_mut().take() {
        Some(name) => Err(unbound(&name)),
        None => Ok(()),
    }
}

fn unbound(name: &str) -> String {
    format!("{FATAL_EXPANSION_PREFIX}{name}: unbound variable")
}

/// Index just past the `]` that closes a subscript whose text starts at `start`.
pub(super) fn subscript_end(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b'\'' | b'"' => {
                i += 1 + memchr::memchr(bytes[i], &bytes[i + 1..])?;
            }
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Splits `text` at the first `sep` that is not quoted, escaped or inside `${...}`/`$(...)`.
fn split_unquoted(text: &str, sep: u8) -> (&str, Option<&str>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == sep {
            return (&text[..i], Some(&text[i + 1..]));
        }
        i = match b {
            b'\\' => i + 2,
            b'\'' | b'"' => memchr::memchr(b, &bytes[i + 1..]).map_or(i + 1, |n| i + n + 2),
            b'$' if bytes[i..].starts_with(b"${") => {
                find_brace_close(text, i + 2).map_or(i + 2, |end| end + 1)
            }
            b'$' if bytes[i..].starts_with(b"$(") => {
                scan_paren_body(text, i + 2).map_or(i + 2, |(_, end)| end)
            }
            b'(' if sep == b':' => scan_paren_body(text, i + 1).map_or(i + 1, |(_, end)| end),
            _ => i + 1,
        };
    }
    (text, None)
}

fn pattern_is_literal(pat: &[(char, bool)]) -> bool {
    !field_has_unquoted_glob(pat)
}

/// `${x/pat/rep}` and its `//`, `/#` and `/%` forms. An unquoted `&` in `rep` stands for the
/// matched text, as in bash 5.2.
fn replace_pattern(
    val: &str,
    pat: &[(char, bool)],
    rep: &[(char, bool)],
    mode: char,
    frame: &PlanFrame,
) -> String {
    if pat.is_empty() && !matches!(mode, '#' | '%') {
        return val.to_string();
    }
    let push_rep = |out: &mut String, matched: &str| {
        for &(c, quoted) in rep {
            if c == '&' && !quoted {
                out.push_str(matched);
            } else {
                out.push(c);
            }
        }
    };
    let mut out = String::with_capacity(val.len());
    if pattern_is_literal(pat) {
        let needle: String = pat.iter().map(|&(c, _)| c).collect();
        let mut rest = val;
        match mode {
            '#' | '%' => {
                let stripped = if mode == '#' {
                    val.strip_prefix(&needle)
                } else {
                    val.strip_suffix(&needle)
                };
                let Some(stripped) = stripped else {
                    return val.to_string();
                };
                if mode == '%' {
                    out.push_str(stripped);
                }
                push_rep(&mut out, &needle);
                rest = if mode == '#' { stripped } else { "" };
            }
            _ => {
                while let Some(pos) = rest.find(&needle) {
                    out.push_str(&rest[..pos]);
                    push_rep(&mut out, &needle);
                    rest = &rest[pos + needle.len()..];
                    if mode != 'g' {
                        break;
                    }
                }
            }
        }
        out.push_str(rest);
        return out;
    }
    let atoms = compile_pattern_atoms(pat);
    let bounds: Vec<usize> = val
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(val.len()))
        .collect();
    let mut k = 0usize;
    while k + 1 < bounds.len() {
        let start = bounds[k];
        if frame.is_aborted() {
            break;
        }
        let ends = bounds[k + 1..].iter().rev();
        let hit = match mode {
            '#' if start != 0 => None,
            '%' => glob_atoms_match(&atoms, &val[start..]).then_some(val.len()),
            _ => ends
                .copied()
                .find(|&end| glob_atoms_match(&atoms, &val[start..end])),
        };
        match hit {
            Some(end) => {
                push_rep(&mut out, &val[start..end]);
                k = bounds.partition_point(|&b| b < end);
                if mode != 'g' {
                    out.push_str(&val[end..]);
                    return out;
                }
            }
            None => {
                out.push_str(&val[start..bounds[k + 1]]);
                k += 1;
            }
        }
    }
    out
}

/// Applies an operator that turns one value into another; `None` when `op` is not one.
fn transform_value(
    val: &str,
    op: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<Option<String>, String> {
    let mut chars = op.chars();
    let first = chars.next().unwrap_or(' ');
    let doubled = chars.next() == Some(first);
    Ok(Some(match first {
        '/' => {
            let (mode, rest) = match op.as_bytes().get(1) {
                Some(b'/') => ('g', &op[2..]),
                Some(b'#') => ('#', &op[2..]),
                Some(b'%') => ('%', &op[2..]),
                _ => ('1', &op[1..]),
            };
            let (pat_raw, rep_raw) = split_unquoted(rest, b'/');
            let pat = expand_word_to_quoted_pattern(pat_raw, frame, sink)?;
            let rep = expand_word_to_quoted_pattern(rep_raw.unwrap_or(""), frame, sink)?;
            replace_pattern(val, &pat, &rep, mode, frame)
        }
        '#' | '%' => {
            let pat = &op[if doubled { 2 } else { 1 }..];
            let pat = expand_word_to_quoted_pattern(pat, frame, sink)?;
            if first == '#' {
                strip_prefix_glob(val, &pat, doubled)
            } else {
                strip_suffix_glob(val, &pat, doubled)
            }
        }
        '^' | ',' | '~' => {
            let pat = &op[if doubled { 2 } else { 1 }..];
            let pat = expand_word_to_quoted_pattern(pat, frame, sink)?;
            let atoms = (!pat.is_empty()).then(|| compile_pattern_atoms(&pat));
            let mut out = String::with_capacity(val.len());
            for (i, c) in val.chars().enumerate() {
                let selected = (doubled || i == 0)
                    && atoms
                        .as_ref()
                        .is_none_or(|a| glob_atoms_match(a, c.encode_utf8(&mut [0u8; 4])));
                let upper = first == '^' || (first == '~' && c.is_lowercase());
                match (selected, upper) {
                    (false, _) => out.push(c),
                    (true, true) => out.extend(c.to_uppercase()),
                    (true, false) => out.extend(c.to_lowercase()),
                }
            }
            out
        }
        '@' => match &op[1..] {
            "Q" => shell_single_quote(val).replace("'\"'\"'", "'\\''"),
            "U" => val.to_uppercase(),
            "L" => val.to_lowercase(),
            "u" => {
                let mut cs = val.chars();
                let head = cs.next().map(|c| c.to_uppercase().to_string());
                head.unwrap_or_default() + cs.as_str()
            }
            _ => return Ok(None),
        },
        _ => return Ok(None),
    }))
}

/// Resolves `:offset[:length]` against `total` elements; returns the selected range.
fn eval_slice_range(
    spec: &str,
    total: usize,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<std::ops::Range<usize>, String> {
    let (off_raw, len_raw) = split_unquoted(spec, b':');
    let mut number = |raw: &str| -> Result<i64, String> {
        if raw.trim().is_empty() {
            return Ok(0);
        }
        eval_arith(raw, frame, sink)
    };
    let total_i = total as i64;
    let mut off = number(off_raw)?;
    if off < 0 {
        off += total_i;
    }
    let len = len_raw.map(&mut number).transpose()?;
    if off < 0 || off > total_i {
        return Ok(0..0);
    }
    let end = match len {
        None => total_i,
        Some(n) if n < 0 => {
            let end = total_i + n;
            if end < off {
                return Err(format!(
                    "{FATAL_EXPANSION_PREFIX}{n}: substring expression < 0"
                ));
            }
            end
        }
        Some(n) => off.saturating_add(n).min(total_i),
    };
    Ok(off as usize..end as usize)
}

fn eval_param_outcome<'a>(
    expr: &'a str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<ParamOutcome<'a>, String> {
    let bytes = expr.as_bytes();
    // `${#x}` is a length; `${#}`, `${#-word}` and friends read the argument count.
    let is_length = bytes.len() > 1
        && bytes[0] == b'#'
        && (bytes[1].is_ascii_alphanumeric() || matches!(bytes[1], b'_' | b'@' | b'*' | b'?'));
    let is_indirect = !is_length
        && bytes.len() > 1
        && bytes[0] == b'!'
        && (bytes[1].is_ascii_alphanumeric() || bytes[1] == b'_' || expr == "!#");
    let body = &expr[usize::from(is_length || is_indirect)..];
    let body_bytes = body.as_bytes();
    let name_end = match body_bytes.first() {
        Some(b'?' | b'#' | b'@' | b'*' | b'$' | b'!' | b'-') => 1,
        Some(c) if c.is_ascii_digit() => body_bytes
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(body.len()),
        _ => body_bytes
            .iter()
            .position(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
            .unwrap_or(body.len()),
    };
    let unsupported =
        || format!("shell parse error: unsupported parameter expansion `${{{expr}}}`");
    if name_end == 0 {
        return Err(unsupported());
    }
    let mut name = body[..name_end].to_string();
    let mut op = &body[name_end..];
    let mut subscript: Option<String> = None;
    if op.starts_with('[') && is_valid_ident(&name) {
        let end = subscript_end(op, 1).ok_or_else(unsupported)?;
        subscript = Some(op[1..end - 1].to_string());
        op = &op[end..];
    }

    if is_indirect {
        if matches!(subscript.as_deref(), Some("@" | "*")) && op.is_empty() {
            let keys = frame.array_elements(&name).into_iter().map(|(k, _)| k);
            return Ok(ParamOutcome::Elements(keys.collect()));
        }
        if op == "*" || op == "@" {
            let mut names: Vec<String> = frame
                .vars
                .keys()
                .chain(frame.arrays.keys())
                .chain(frame.state.assoc.keys())
                .cloned()
                .chain(frame.env.keys().map(|k| k.to_string_lossy().into_owned()))
                .filter(|n| n.starts_with(&name))
                .collect();
            names.sort();
            names.dedup();
            return Ok(ParamOutcome::Elements(names));
        }
        let target = match subscript.take() {
            Some(idx) => lookup_array_elem(&name, &idx, frame, sink)?,
            None => frame.get_var(&name).unwrap_or_default(),
        };
        match target.find('[') {
            Some(br) if target.ends_with(']') => {
                subscript = Some(target[br + 1..target.len() - 1].to_string());
                name = target[..br].to_string();
            }
            _ => name = target,
        }
        if !is_valid_ident(&name) && name.parse::<usize>().is_err() {
            return Err(format!(
                "{FATAL_EXPANSION_PREFIX}{name}: invalid variable name"
            ));
        }
    }

    // `@` and `*` forms work on every element.
    let star = subscript.as_deref() == Some("*") || (subscript.is_none() && name == "*");
    if star || subscript.as_deref() == Some("@") || (subscript.is_none() && name == "@") {
        let positional = subscript.is_none();
        let elements: Vec<String> = if positional {
            frame.positional.clone()
        } else {
            let pairs = frame.array_elements(&name).into_iter();
            pairs.map(|(_, v)| v).collect()
        };
        if is_length {
            return Ok(ParamOutcome::Scalar(elements.len().to_string()));
        }
        let result = if op.is_empty() {
            elements
        } else if let Some(word) = op.strip_prefix(":-").or_else(|| op.strip_prefix('-')) {
            if elements.is_empty() {
                return Ok(ParamOutcome::Word(word));
            }
            elements
        } else if let Some(word) = op.strip_prefix(":+").or_else(|| op.strip_prefix('+')) {
            return Ok(if elements.is_empty() {
                ParamOutcome::Scalar(String::new())
            } else {
                ParamOutcome::Word(word)
            });
        } else if let Some(spec) = op.strip_prefix(':') {
            let mut all = elements;
            if positional {
                all.insert(0, frame.get_var("0").unwrap_or_default());
            }
            let range = eval_slice_range(spec, all.len(), frame, sink)?;
            all[range].to_vec()
        } else {
            let mut mapped = Vec::with_capacity(elements.len());
            for v in &elements {
                mapped.push(transform_value(v, op, frame, sink)?.ok_or_else(unsupported)?);
            }
            mapped
        };
        return Ok(if star {
            ParamOutcome::Scalar(result.join(&frame.ifs_joiner()))
        } else {
            ParamOutcome::Elements(result)
        });
    }

    let val_opt = match &subscript {
        Some(idx) => {
            let key = array_key(&name, idx, frame, sink)?;
            let elements = frame.array_elements(&name);
            elements
                .into_iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v)
        }
        None => frame.get_var(&name),
    };
    let set_default = |v: &str, frame: &mut PlanFrame, sink: &mut OutputBuf| match &subscript {
        Some(idx) => set_element(&name, idx, v.to_string(), false, frame, sink),
        None => {
            frame.set_var(&name, v.to_string());
            Ok(())
        }
    };
    let (null_counts, word_op) = match op.strip_prefix(':') {
        Some(rest) if rest.starts_with(['-', '=', '?', '+']) => (true, rest),
        _ => (false, op),
    };
    let missing = match &val_opt {
        None => true,
        Some(v) => null_counts && v.is_empty(),
    };
    if !is_length {
        if let Some(word) = word_op.strip_prefix('-') {
            return Ok(match val_opt {
                Some(v) if !missing => ParamOutcome::Scalar(v),
                _ => ParamOutcome::Word(word),
            });
        }
        if let Some(word) = word_op.strip_prefix('+') {
            return Ok(if missing {
                ParamOutcome::Scalar(String::new())
            } else {
                ParamOutcome::Word(word)
            });
        }
        if let Some(word) = word_op.strip_prefix('=') {
            if !missing {
                return Ok(ParamOutcome::Scalar(val_opt.unwrap_or_default()));
            }
            let word = prepare_word(word, false, frame).into_owned();
            let v = expand_word_scalar(&word, frame, sink)?;
            set_default(&v, frame, sink)?;
            return Ok(ParamOutcome::Scalar(v));
        }
        if let Some(word) = word_op.strip_prefix('?') {
            if !missing {
                return Ok(ParamOutcome::Scalar(val_opt.unwrap_or_default()));
            }
            let mut detail = expand_word_scalar(word, frame, sink)?;
            if detail.is_empty() {
                detail = if null_counts {
                    "parameter null or not set"
                } else {
                    "parameter not set"
                }
                .to_string();
            }
            return Err(format!("{FATAL_EXPANSION_PREFIX}{name}: {detail}"));
        }
    }
    if val_opt.is_none() && frame.state.nounset {
        return Err(format!("{FATAL_EXPANSION_PREFIX}{name}: unbound variable"));
    }
    let val = val_opt.unwrap_or_default();
    if is_length {
        if !op.is_empty() {
            return Err(unsupported());
        }
        return Ok(ParamOutcome::Scalar(val.chars().count().to_string()));
    }
    if op.is_empty() {
        return Ok(ParamOutcome::Scalar(val));
    }
    if let Some(spec) = op.strip_prefix(':') {
        let chars: Vec<char> = val.chars().collect();
        let range = eval_slice_range(spec, chars.len(), frame, sink)?;
        return Ok(ParamOutcome::Scalar(chars[range].iter().collect()));
    }
    match transform_value(&val, op, frame, sink)? {
        Some(v) => Ok(ParamOutcome::Scalar(v)),
        None => Err(unsupported()),
    }
}

/// Turns a raw subscript into the key used by [`PlanFrame::array_elements`].
fn array_key(
    name: &str,
    raw: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<String, String> {
    if frame.state.assoc.contains_key(name) {
        return expand_word_scalar(raw, frame, sink);
    }
    let idx = eval_arith(raw, frame, sink)?;
    if idx >= 0 {
        return Ok(idx.to_string());
    }
    let elements = frame.array_elements(name);
    let next = elements.last().and_then(|(k, _)| k.parse::<i64>().ok());
    Ok((next.map_or(0, |k| k + 1) + idx).to_string())
}

fn lookup_array_elem(
    name: &str,
    idx_expr: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<String, String> {
    let key = array_key(name, idx_expr, frame, sink)?;
    Ok(array_element(name, &key, frame).unwrap_or_default())
}

fn array_element(name: &str, key: &str, frame: &PlanFrame) -> Option<String> {
    if let (Some(arr), Ok(idx)) = (frame.arrays.get(name), key.parse::<usize>()) {
        return arr.get(&idx).cloned();
    }
    let elements = frame.array_elements(name);
    elements.into_iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Stores `name[raw_idx]=val`, or appends to that element.
fn set_element(
    name: &str,
    raw_idx: &str,
    val: String,
    append: bool,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<(), String> {
    let key = array_key(name, raw_idx, frame, sink)?;
    let val = if append {
        array_element(name, &key, frame).unwrap_or_default() + &val
    } else {
        val
    };
    store_element(name, key, val, frame)
}

fn store_element(
    name: &str,
    key: String,
    val: String,
    frame: &mut PlanFrame,
) -> Result<(), String> {
    if let Some(entries) = frame.state.assoc.get_mut(name) {
        match entries.iter_mut().find(|(k, _)| *k == key) {
            Some((_, slot)) => *slot = val,
            None => entries.push((key, val)),
        }
        return Ok(());
    }
    let Ok(idx) = key.parse::<usize>() else {
        return Err(format!(
            "{RUNTIME_ARITH_ERR_PREFIX}negative array subscript not supported"
        ));
    };
    frame.set_array_elem(name, idx, val);
    Ok(())
}

/// Performs one assignment word: `x=v`, `x+=v`, `a[i]=v` or `a[i]+=v`.
fn assign_word(
    lhs: &str,
    val: String,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<(), String> {
    let base = lhs.strip_suffix('+').unwrap_or(lhs);
    let append = base.len() != lhs.len();
    if let Some((name, idx)) = parse_indexed_lhs(base) {
        return set_element(name, idx, val, append, frame, sink);
    }
    let old = append
        .then(|| frame.get_var(base))
        .flatten()
        .unwrap_or_default();
    let val = if frame.state.integers.contains(base) {
        let expr = if append {
            format!("{}+({val})", if old.is_empty() { "0" } else { &old })
        } else {
            val
        };
        eval_arith_or_zero(&expr, frame, sink)?.to_string()
    } else {
        old + &val
    };
    frame.set_var(base, val);
    Ok(())
}

fn strip_prefix_glob(val: &str, pat: &[(char, bool)], greedy: bool) -> String {
    let atoms = compile_pattern_atoms(pat);
    let char_indices: Vec<usize> = val
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(val.len()))
        .collect();
    if greedy {
        for &end in char_indices.iter().rev() {
            if glob_atoms_match(&atoms, &val[..end]) {
                return val[end..].to_string();
            }
        }
    } else {
        for &end in &char_indices {
            if glob_atoms_match(&atoms, &val[..end]) {
                return val[end..].to_string();
            }
        }
    }
    val.to_string()
}

fn strip_suffix_glob(val: &str, pat: &[(char, bool)], greedy: bool) -> String {
    let atoms = compile_pattern_atoms(pat);
    let char_indices: Vec<usize> = val
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(val.len()))
        .collect();
    if greedy {
        for &start in &char_indices {
            if glob_atoms_match(&atoms, &val[start..]) {
                return val[..start].to_string();
            }
        }
    } else {
        for &start in char_indices.iter().rev() {
            if glob_atoms_match(&atoms, &val[start..]) {
                return val[..start].to_string();
            }
        }
    }
    val.to_string()
}

fn expand_word_scalar(
    word: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<String, String> {
    Ok(expand_word_to_fields_inner(word, frame, false, false, sink)?.join(" "))
}

/// Expands a shell pattern word (`case`, `${var#pat}`, `${var%pat}`) into per-character
/// `(char, quoted)` segments for `compile_pattern_atoms` so quoted `-`, `!`, `^`, `]`, `[`,
/// `*`, `?`, and `\` all remain literal without lossy string flattening.
fn expand_word_to_quoted_pattern(
    word: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<Vec<(char, bool)>, String> {
    let mut had_quotes = false;
    let mut current: Vec<(char, bool)> = Vec::new();
    let mut fields: Vec<Vec<(char, bool)>> = Vec::new();
    expand_word_into_fields(
        word,
        frame,
        false,
        false,
        false,
        0,
        &mut current,
        &mut had_quotes,
        &mut fields,
        sink,
    )?;
    check_unbound(frame)?;
    if !current.is_empty() || had_quotes {
        fields.push(current);
    }
    let mut out = Vec::new();
    for (idx, field) in fields.into_iter().enumerate() {
        if idx > 0 {
            out.push((' ', false));
        }
        out.extend(field);
    }
    Ok(out)
}

/// Expands a single raw shell word into 0..N argument strings (supporting `"${arr[@]}"`, `"$@"`,
/// variable/param/arithmetic/command substitution, quote removal, and optional glob expansion).
fn expand_word_to_fields(
    word: &str,
    frame: &mut PlanFrame,
    allow_glob: bool,
    sink: &mut OutputBuf,
) -> Result<Vec<String>, String> {
    expand_word_to_fields_inner(word, frame, allow_glob, true, sink)
}

fn expand_word_to_fields_inner(
    word: &str,
    frame: &mut PlanFrame,
    allow_glob: bool,
    word_split: bool,
    sink: &mut OutputBuf,
) -> Result<Vec<String>, String> {
    // Fast-path exact `"${arr[@]}"` or `"$@"` -> preserves every element verbatim!
    // Require `!inner.contains('}')` so `"${a[0]}|${a[1]}|${#a[@]}"` is not treated as one `${...}`!
    if let Some(inner) = word.strip_prefix("\"${").and_then(|s| s.strip_suffix("}\"")) {
        if !inner.contains('}') && inner.ends_with("[@]") {
            return eval_param_expr(inner, frame, sink);
        }
    }
    if word == "\"$@\"" {
        return Ok(frame.positional.clone());
    }

    let mut had_quotes_in_cur = false;
    let mut current: Vec<(char, bool)> = Vec::new();
    let mut fields: Vec<Vec<(char, bool)>> = Vec::new();

    expand_word_into_fields(
        word,
        frame,
        word_split,
        false,
        false,
        0,
        &mut current,
        &mut had_quotes_in_cur,
        &mut fields,
        sink,
    )?;

    check_unbound(frame)?;
    if !current.is_empty() || had_quotes_in_cur {
        fields.push(current);
    }

    let mut out = Vec::with_capacity(fields.len());
    for field in fields {
        let plain: String = field.iter().map(|&(c, _)| c).collect();
        if allow_glob && field_has_unquoted_glob(&field) {
            let expanded = expand_glob_field(&field, &plain, frame)?;
            if expanded.is_empty() && frame.state.nullglob {
                continue;
            }
            if expanded.is_empty() {
                out.push(plain);
            } else {
                out.extend(expanded);
            }
        } else {
            out.push(plain);
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn expand_word_into_fields(
    word: &str,
    frame: &mut PlanFrame,
    word_split: bool,
    split_literal_ifs: bool,
    outer_dq: bool,
    depth: usize,
    current: &mut Vec<(char, bool)>,
    had_quotes_in_cur: &mut bool,
    fields: &mut Vec<Vec<(char, bool)>>,
    sink: &mut OutputBuf,
) -> Result<(), String> {
    if depth > MAX_PARSE_DEPTH {
        return Err("shell expansion error: maximum parameter nesting depth exceeded".to_string());
    }
    let bytes = word.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut dq_start_len = 0usize;
    let mut dq_prev_had_quotes = false;
    let mut dq_saw_empty_at = false;
    let mut dq_saw_other_content = false;

    let push_chars = |dst: &mut Vec<(char, bool)>, s: &str, quoted: bool| {
        for ch in s.chars() {
            dst.push((ch, quoted));
        }
    };

    let push_quoted_elements = |vals: Vec<String>,
                                word_split: bool,
                                current: &mut Vec<(char, bool)>,
                                had_quotes_in_cur: &mut bool,
                                fields: &mut Vec<Vec<(char, bool)>>,
                                saw_empty_at: &mut bool,
                                saw_other_content: &mut bool| {
        if !word_split {
            push_chars(current, &vals.join(" "), true);
            *saw_other_content = true;
        } else if vals.is_empty() {
            *saw_empty_at = true;
        } else {
            let mut it = vals.into_iter();
            if let Some(first) = it.next() {
                push_chars(current, &first, true);
                *had_quotes_in_cur = true;
                *saw_other_content = true;
            }
            for v in it {
                fields.push(std::mem::take(current));
                push_chars(current, &v, true);
                *had_quotes_in_cur = true;
                *saw_other_content = true;
            }
        }
    };

    while i < len {
        check_word_size(current)?;
        let b = bytes[i];
        if outer_dq {
            // Expanding the word operand of `"${var:-word}"` / `"${var:+word}"` inside outer
            // double quotes: every character is quoted, inner `"..."` is quote-removed, inner
            // `'` is literal (POSIX/Bash), `\` escapes `"`, `\`, `$`, `` ` ``, `\n`, `}`, and
            // `@` expansions (`${arr[@]}`, `$@`) still split into separate quoted fields.
            if b == b'"' {
                in_dq = !in_dq;
                i += 1;
                continue;
            }
            if b == b'\\' && i + 1 < len {
                if bytes[i + 1] == b'\r' && bytes.get(i + 2) == Some(&b'\n') {
                    i += 3;
                    continue;
                }
                let next = word[i + 1..].chars().next().unwrap();
                if matches!(next, '"' | '\\' | '$' | '`' | '\n' | '}') {
                    if next != '\n' {
                        current.push((next, true));
                    }
                } else {
                    current.push(('\\', true));
                    current.push((next, true));
                }
                i += 1 + next.len_utf8();
                continue;
            }
            if bytes[i..].starts_with(b"$((") {
                let end = scan_arith_end(word, i + 3)?;
                let val = eval_arith(&word[i + 3..end - 2], frame, sink)?;
                push_chars(current, &val.to_string(), true);
                i = end;
                continue;
            }
            if bytes[i..].starts_with(b"$(") {
                let (inner, end) = scan_paren_body(word, i + 2)?;
                let sub = eval_cmd_subst(&inner, frame, sink)?;
                push_chars(current, &sub, true);
                i = end;
                continue;
            }
            if bytes[i..].starts_with(b"${") {
                let end = find_brace_close(word, i + 2)
                    .ok_or_else(|| "shell parse error: unclosed `${`".to_string())?;
                match eval_param_outcome(&word[i + 2..end], frame, sink)? {
                    ParamOutcome::Scalar(val) => {
                        push_chars(current, &val, true);
                    }
                    ParamOutcome::Elements(vals) => {
                        let mut dummy_e = false;
                        let mut dummy_o = false;
                        push_quoted_elements(
                            vals,
                            word_split,
                            current,
                            had_quotes_in_cur,
                            fields,
                            &mut dummy_e,
                            &mut dummy_o,
                        );
                    }
                    ParamOutcome::Word(sub_word) => {
                        expand_word_into_fields(
                            sub_word,
                            frame,
                            word_split,
                            false,
                            true,
                            depth + 1,
                            current,
                            had_quotes_in_cur,
                            fields,
                            sink,
                        )?;
                    }
                }
                i = end + 1;
                continue;
            }
            if b == b'$' && i + 1 < len {
                if bytes[i + 1] == b'@' {
                    let mut dummy_e = false;
                    let mut dummy_o = false;
                    push_quoted_elements(
                        frame.positional.clone(),
                        word_split,
                        current,
                        had_quotes_in_cur,
                        fields,
                        &mut dummy_e,
                        &mut dummy_o,
                    );
                    i += 2;
                    continue;
                }
                let (val, next_i) = eval_simple_dollar(word, i + 1, frame);
                push_chars(current, &val, true);
                i = next_i;
                continue;
            }
            let ch = word[i..].chars().next().unwrap();
            current.push((ch, true));
            i += ch.len_utf8();
            continue;
        }

        if in_sq {
            if b == b'\'' {
                in_sq = false;
            } else {
                let ch = word[i..].chars().next().unwrap();
                current.push((ch, true));
                i += ch.len_utf8();
                continue;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'"' {
                in_dq = false;
                if dq_saw_empty_at && !dq_saw_other_content && current.len() == dq_start_len {
                    *had_quotes_in_cur = dq_prev_had_quotes;
                }
                i += 1;
                continue;
            }
            if b == b'\\' && i + 1 < len {
                if bytes[i + 1] == b'\r' && bytes.get(i + 2) == Some(&b'\n') {
                    i += 3;
                    continue;
                }
                let next = word[i + 1..].chars().next().unwrap();
                if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                    if next != '\n' {
                        current.push((next, true));
                        dq_saw_other_content = true;
                    }
                } else {
                    current.push(('\\', true));
                    current.push((next, true));
                    dq_saw_other_content = true;
                }
                i += 1 + next.len_utf8();
                continue;
            }
            if bytes[i..].starts_with(b"$((") {
                let end = scan_arith_end(word, i + 3)?;
                let val = eval_arith(&word[i + 3..end - 2], frame, sink)?;
                push_chars(current, &val.to_string(), true);
                dq_saw_other_content = true;
                i = end;
                continue;
            }
            if bytes[i..].starts_with(b"$(") {
                let (inner, end) = scan_paren_body(word, i + 2)?;
                let sub = eval_cmd_subst(&inner, frame, sink)?;
                push_chars(current, &sub, true);
                dq_saw_other_content = true;
                i = end;
                continue;
            }
            if bytes[i..].starts_with(b"${") {
                let end = find_brace_close(word, i + 2)
                    .ok_or_else(|| "shell parse error: unclosed `${`".to_string())?;
                match eval_param_outcome(&word[i + 2..end], frame, sink)? {
                    ParamOutcome::Scalar(val) => {
                        push_chars(current, &val, true);
                        dq_saw_other_content = true;
                    }
                    ParamOutcome::Elements(vals) => {
                        push_quoted_elements(
                            vals,
                            word_split,
                            current,
                            had_quotes_in_cur,
                            fields,
                            &mut dq_saw_empty_at,
                            &mut dq_saw_other_content,
                        );
                    }
                    ParamOutcome::Word(sub_word) => {
                        dq_saw_other_content = true;
                        expand_word_into_fields(
                            sub_word,
                            frame,
                            word_split,
                            false,
                            true,
                            depth + 1,
                            current,
                            had_quotes_in_cur,
                            fields,
                            sink,
                        )?;
                    }
                }
                i = end + 1;
                continue;
            }
            if b == b'$' && i + 1 < len {
                if bytes[i + 1] == b'@' {
                    push_quoted_elements(
                        frame.positional.clone(),
                        word_split,
                        current,
                        had_quotes_in_cur,
                        fields,
                        &mut dq_saw_empty_at,
                        &mut dq_saw_other_content,
                    );
                    i += 2;
                    continue;
                }
                let (val, next_i) = eval_simple_dollar(word, i + 1, frame);
                push_chars(current, &val, true);
                dq_saw_other_content = true;
                i = next_i;
                continue;
            }
            let ch = word[i..].chars().next().unwrap();
            current.push((ch, true));
            dq_saw_other_content = true;
            i += ch.len_utf8();
            continue;
        }

        // Unquoted
        if b == b'\'' {
            in_sq = true;
            *had_quotes_in_cur = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = true;
            dq_start_len = current.len();
            dq_prev_had_quotes = *had_quotes_in_cur;
            dq_saw_empty_at = false;
            dq_saw_other_content = false;
            *had_quotes_in_cur = true;
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < len {
            if bytes[i + 1] == b'\r' && bytes.get(i + 2) == Some(&b'\n') {
                // CRLF line continuation: remove completely without marking the field quoted.
                i += 3;
                continue;
            }
            let next = word[i + 1..].chars().next().unwrap();
            if next != '\n' {
                current.push((next, true));
                *had_quotes_in_cur = true;
            }
            i += 1 + next.len_utf8();
            continue;
        }
        if bytes[i..].starts_with(b"$((") {
            let end = scan_arith_end(word, i + 3)?;
            let val = eval_arith(&word[i + 3..end - 2], frame, sink)?;
            push_chars(current, &val.to_string(), false);
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"$(") {
            let (inner, end) = scan_paren_body(word, i + 2)?;
            let sub = eval_cmd_subst(&inner, frame, sink)?;
            if word_split {
                push_unquoted_expansion(
                    &sub,
                    frame.custom_ifs(),
                    current,
                    had_quotes_in_cur,
                    fields,
                );
            } else {
                push_chars(current, &sub, false);
            }
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"${") {
            let end = find_brace_close(word, i + 2)
                .ok_or_else(|| "shell parse error: unclosed `${`".to_string())?;
            match eval_param_outcome(&word[i + 2..end], frame, sink)? {
                ParamOutcome::Word(sub_word) => {
                    let sub_word = prepare_word(sub_word, false, frame).into_owned();
                    expand_word_into_fields(
                        &sub_word,
                        frame,
                        word_split,
                        word_split,
                        false,
                        depth + 1,
                        current,
                        had_quotes_in_cur,
                        fields,
                        sink,
                    )?;
                }
                ParamOutcome::Scalar(val) => {
                    if !word_split {
                        push_chars(current, &val, false);
                    } else {
                        push_unquoted_expansion(
                            &val,
                            frame.custom_ifs(),
                            current,
                            had_quotes_in_cur,
                            fields,
                        );
                    }
                }
                ParamOutcome::Elements(vals) => {
                    if !word_split {
                        push_chars(current, &vals.join(" "), false);
                    } else if vals.len() > 1 {
                        for (k, v) in vals.into_iter().enumerate() {
                            if k > 0 {
                                fields.push(std::mem::take(current));
                                *had_quotes_in_cur = false;
                            }
                            push_unquoted_expansion(
                                &v,
                                frame.custom_ifs(),
                                current,
                                had_quotes_in_cur,
                                fields,
                            );
                        }
                    } else if let Some(v) = vals.into_iter().next() {
                        push_unquoted_expansion(
                            &v,
                            frame.custom_ifs(),
                            current,
                            had_quotes_in_cur,
                            fields,
                        );
                    }
                }
            }
            i = end + 1;
            continue;
        }
        if b == b'$' && i + 1 < len {
            if bytes[i + 1] == b'@' {
                if !word_split {
                    push_chars(current, &frame.positional.join(" "), false);
                } else {
                    for (k, v) in frame.positional.clone().into_iter().enumerate() {
                        if k > 0 {
                            fields.push(std::mem::take(current));
                            *had_quotes_in_cur = false;
                        }
                        push_unquoted_expansion(
                            &v,
                            frame.custom_ifs(),
                            current,
                            had_quotes_in_cur,
                            fields,
                        );
                    }
                }
                i += 2;
                continue;
            }
            let (val, next_i) = eval_simple_dollar(word, i + 1, frame);
            if word_split {
                push_unquoted_expansion(
                    &val,
                    frame.custom_ifs(),
                    current,
                    had_quotes_in_cur,
                    fields,
                );
            } else {
                push_chars(current, &val, false);
            }
            i = next_i;
            continue;
        }
        let ch = word[i..].chars().next().unwrap();
        if split_literal_ifs && is_ifs_space(ch) {
            if !current.is_empty() || *had_quotes_in_cur {
                fields.push(std::mem::take(current));
                *had_quotes_in_cur = false;
            }
        } else {
            current.push((ch, false));
        }
        i += ch.len_utf8();
    }
    check_word_size(current)
}

/// `s=$s$s` in a loop would otherwise use up the memory of the whole fastsh process.
fn check_word_size(word: &[(char, bool)]) -> Result<(), String> {
    if word.len() > MAX_WORD_CHARS {
        return Err("shell expansion error: a value has more than 32 million characters".into());
    }
    Ok(())
}

/// POSIX default `IFS` whitespace is strictly ASCII space, tab, and newline (never Unicode NBSP
/// or EM SPACE like U+00A0 / U+2003).
fn is_ifs_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n')
}

fn field_has_unquoted_glob(field: &[(char, bool)]) -> bool {
    field
        .iter()
        .any(|&(ch, quoted)| !quoted && matches!(ch, '*' | '?' | '['))
}

/// Splits an unquoted expansion into fields. Whitespace separators collapse; every other `IFS`
/// character ends exactly one field, together with the whitespace around it.
fn push_unquoted_expansion(
    val: &str,
    ifs: Option<&str>,
    current: &mut Vec<(char, bool)>,
    had_quotes_in_cur: &mut bool,
    fields: &mut Vec<Vec<(char, bool)>>,
) {
    let mut after_space = false;
    for c in val.chars() {
        let is_separator = match ifs {
            None => is_ifs_space(c),
            Some(set) => set.contains(c),
        };
        if !is_separator {
            current.push((c, false));
            after_space = false;
            continue;
        }
        let pending = !current.is_empty() || *had_quotes_in_cur;
        if pending || (!is_ifs_space(c) && !after_space) {
            fields.push(std::mem::take(current));
            *had_quotes_in_cur = false;
            after_space = is_ifs_space(c);
        } else if !is_ifs_space(c) {
            after_space = false;
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum PosixCharClass {
    Alnum,
    Alpha,
    Ascii,
    Blank,
    Cntrl,
    Digit,
    Graph,
    Lower,
    Print,
    Punct,
    Space,
    Upper,
    Word,
    Xdigit,
}

impl PosixCharClass {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "alnum" => Some(Self::Alnum),
            "alpha" => Some(Self::Alpha),
            "ascii" => Some(Self::Ascii),
            "blank" => Some(Self::Blank),
            "cntrl" => Some(Self::Cntrl),
            "digit" => Some(Self::Digit),
            "graph" => Some(Self::Graph),
            "lower" => Some(Self::Lower),
            "print" => Some(Self::Print),
            "punct" => Some(Self::Punct),
            "space" => Some(Self::Space),
            "upper" => Some(Self::Upper),
            "word" => Some(Self::Word),
            "xdigit" => Some(Self::Xdigit),
            _ => None,
        }
    }

    fn matches(self, c: char) -> bool {
        match self {
            Self::Alnum => c.is_ascii_alphanumeric(),
            Self::Alpha => c.is_ascii_alphabetic(),
            Self::Ascii => c.is_ascii(),
            Self::Blank => matches!(c, ' ' | '\t'),
            Self::Cntrl => c.is_ascii_control(),
            Self::Digit => c.is_ascii_digit(),
            Self::Graph => c.is_ascii_graphic(),
            Self::Lower => c.is_ascii_lowercase(),
            Self::Print => c.is_ascii_graphic() || c == ' ',
            Self::Punct => c.is_ascii_punctuation(),
            Self::Space => matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'),
            Self::Upper => c.is_ascii_uppercase(),
            Self::Word => c.is_ascii_alphanumeric() || c == '_',
            Self::Xdigit => c.is_ascii_hexdigit(),
        }
    }
}

#[derive(Clone, Debug)]
enum GlobAtom {
    Star,
    Any,
    Char(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        classes: Vec<PosixCharClass>,
    },
    /// Invalid bracket expression (such as an unknown `[:bogus:]` class): matches nothing so
    /// filename globbing falls back to the literal pattern instead of selecting unrelated files.
    Never,
}

fn parse_posix_bracket_item_quoted(
    seg: &[(char, bool)],
    idx: usize,
    limit: usize,
) -> Option<(char, String, usize)> {
    if idx + 1 >= limit || seg[idx].1 || seg[idx].0 != '[' {
        return None;
    }
    let tag = seg[idx + 1].0;
    if seg[idx + 1].1 || !matches!(tag, ':' | '.' | '=') {
        return None;
    }
    let mut p = idx + 2;
    while p + 1 < limit {
        if !seg[p].1 && seg[p].0 == tag && !seg[p + 1].1 && seg[p + 1].0 == ']' {
            let inner: String = seg[idx + 2..p].iter().map(|&(c, _)| c).collect();
            return Some((tag, inner, p + 2));
        }
        p += 1;
    }
    None
}

enum BracketItem {
    /// A single character endpoint (plain char or single-char collating symbol `[.c.]`).
    Endpoint(char),
    /// A POSIX character class (`[:digit:]`, etc.); cannot be a range endpoint.
    Class(PosixCharClass),
    /// A POSIX equivalence class (`[=a=]`); cannot be a range endpoint.
    Equiv(char),
    /// Unknown class or unsupported multi-char collating/equivalence element.
    Invalid,
}

fn parse_bracket_item_quoted(
    seg: &[(char, bool)],
    idx: usize,
    limit: usize,
) -> (BracketItem, usize) {
    if let Some((tag, inner, next_idx)) = parse_posix_bracket_item_quoted(seg, idx, limit) {
        let item = match tag {
            ':' => match PosixCharClass::from_name(&inner) {
                Some(cls) => BracketItem::Class(cls),
                None => BracketItem::Invalid,
            },
            '.' => {
                let mut it = inner.chars();
                match (it.next(), it.next()) {
                    (Some(c), None) => BracketItem::Endpoint(c),
                    _ => BracketItem::Invalid,
                }
            }
            '=' => {
                let mut it = inner.chars();
                match (it.next(), it.next()) {
                    (Some(c), None) => BracketItem::Equiv(c),
                    _ => BracketItem::Invalid,
                }
            }
            _ => BracketItem::Invalid,
        };
        return (item, next_idx);
    }
    (BracketItem::Endpoint(seg[idx].0), idx + 1)
}

/// Compiles a shell pattern (`case`, `${var#pat}`, `${var%pat}`) into `GlobAtom`s while
/// respecting both shell-level quoting (`(ch, true)`) AND unquoted `\` pattern escapes
/// (such as `p='a\-z'; case b in [$p]) ...`).
fn compile_pattern_atoms(pat: &[(char, bool)]) -> Vec<GlobAtom> {
    let mut norm = Vec::with_capacity(pat.len());
    let mut i = 0usize;
    while i < pat.len() {
        let (ch, quoted) = pat[i];
        if !quoted && ch == '\\' && i + 1 < pat.len() {
            norm.push((pat[i + 1].0, true));
            i += 2;
        } else {
            norm.push((ch, quoted));
            i += 1;
        }
    }
    compile_glob_segment(&norm)
}

fn compile_glob_segment(seg: &[(char, bool)]) -> Vec<GlobAtom> {
    let mut atoms = Vec::with_capacity(seg.len());
    let mut i = 0usize;
    let len = seg.len();
    while i < len {
        let (ch, quoted) = seg[i];
        if quoted {
            atoms.push(GlobAtom::Char(ch));
            i += 1;
            continue;
        }
        match ch {
            '*' => {
                if !matches!(atoms.last(), Some(GlobAtom::Star)) {
                    atoms.push(GlobAtom::Star);
                }
                i += 1;
            }
            '?' => {
                atoms.push(GlobAtom::Any);
                i += 1;
            }
            '[' => {
                let mut k = i + 1;
                let mut negated = false;
                if k < len && !seg[k].1 && matches!(seg[k].0, '!' | '^') {
                    negated = true;
                    k += 1;
                }
                let class_start = k;
                // POSIX: a `]` immediately after `[` or `[!` is a literal member, not the closer;
                // nested `[:class:]`, `[.col.]`, `[=eq=]` must be skipped atomically so the inner
                // `]` never terminates the outer bracket expression early.
                let mut scan = class_start;
                if scan < len && !seg[scan].1 && seg[scan].0 == ']' {
                    scan += 1;
                }
                let mut close_idx = None;
                while scan < len {
                    if let Some((_, _, next_scan)) = parse_posix_bracket_item_quoted(seg, scan, len)
                    {
                        scan = next_scan;
                        continue;
                    }
                    if !seg[scan].1 && seg[scan].0 == ']' {
                        close_idx = Some(scan);
                        break;
                    }
                    scan += 1;
                }
                if let Some(close) = close_idx {
                    let mut ranges = Vec::new();
                    let mut classes = Vec::new();
                    let mut invalid = false;
                    let mut m = class_start;
                    while m < close {
                        let (item, next_m) = parse_bracket_item_quoted(seg, m, close);
                        match item {
                            BracketItem::Endpoint(lo) => {
                                // Range `lo-hi` when followed by an UNQUOTED `-` and another item:
                                // both plain chars and single-char collating symbols `[.c.]` are
                                // valid endpoints (`[[.a.]-[.z.]]`, `[a-[.z.]]`, `[[.a.]-z]`),
                                // while `a-[:digit:]` / `a-[=z=]` is an invalid range.
                                if next_m + 1 < close && !seg[next_m].1 && seg[next_m].0 == '-' {
                                    let (rhs, after_rhs) =
                                        parse_bracket_item_quoted(seg, next_m + 1, close);
                                    match rhs {
                                        BracketItem::Endpoint(hi) => ranges.push((lo, hi)),
                                        BracketItem::Class(_)
                                        | BracketItem::Equiv(_)
                                        | BracketItem::Invalid => invalid = true,
                                    }
                                    m = after_rhs;
                                } else {
                                    ranges.push((lo, lo));
                                    m = next_m;
                                }
                            }
                            BracketItem::Class(cls) => {
                                classes.push(cls);
                                m = next_m;
                            }
                            BracketItem::Equiv(c) => {
                                ranges.push((c, c));
                                m = next_m;
                            }
                            BracketItem::Invalid => {
                                invalid = true;
                                m = next_m;
                            }
                        }
                    }
                    if invalid {
                        atoms.push(GlobAtom::Never);
                    } else {
                        atoms.push(GlobAtom::Class {
                            negated,
                            ranges,
                            classes,
                        });
                    }
                    i = close + 1;
                } else {
                    atoms.push(GlobAtom::Char('['));
                    i += 1;
                }
            }
            other => {
                atoms.push(GlobAtom::Char(other));
                i += 1;
            }
        }
    }
    atoms
}

fn glob_atoms_match(atoms: &[GlobAtom], name: &str) -> bool {
    let chars: Vec<char> = name.chars().collect();
    let n = chars.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;
    for atom in atoms {
        match atom {
            GlobAtom::Star => {
                for j in 0..n {
                    if dp[j] {
                        dp[j + 1] = true;
                    }
                }
            }
            GlobAtom::Any => {
                let mut next = vec![false; n + 1];
                for j in 0..n {
                    if dp[j] {
                        next[j + 1] = true;
                    }
                }
                dp = next;
            }
            GlobAtom::Char(expected) => {
                let mut next = vec![false; n + 1];
                for j in 0..n {
                    if dp[j] && chars[j] == *expected {
                        next[j + 1] = true;
                    }
                }
                dp = next;
            }
            GlobAtom::Class {
                negated,
                ranges,
                classes,
            } => {
                let mut next = vec![false; n + 1];
                for j in 0..n {
                    if dp[j] {
                        let c = chars[j];
                        let hit = ranges.iter().any(|&(lo, hi)| c >= lo && c <= hi)
                            || classes.iter().any(|cls| cls.matches(c));
                        if hit != *negated {
                            next[j + 1] = true;
                        }
                    }
                }
                dp = next;
            }
            GlobAtom::Never => {
                return false;
            }
        }
    }
    dp[n]
}

fn expand_glob_field(
    field: &[(char, bool)],
    plain: &str,
    frame: &PlanFrame,
) -> Result<Vec<String>, String> {
    const MAX_GLOB_MATCHES: usize = 65_536;
    // The `?` of `https://host/page?id=1` names no file.
    let scheme = plain.split_once("://").map_or("", |(scheme, _)| scheme);
    if scheme.len() > 1 && scheme.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Ok(Vec::new());
    }
    let ctx = frame.exec_ctx();

    // Parse path anchor directly from `field` without ever passing `frame.cwd` through glob
    // matching, so working directories containing `[x]`, `.hidden`, or spaces stay literal.
    let is_sep = |c: char| c == '/' || c == '\\';
    let mut idx = 0usize;
    let (base_dir, disp_prefix) = if field.len() >= 3
        && field[0].0.is_ascii_alphabetic()
        && field[1].0 == ':'
        && is_sep(field[2].0)
    {
        let drive = field[0].0;
        idx = 2;
        while idx < field.len() && is_sep(field[idx].0) {
            idx += 1;
        }
        (PathBuf::from(format!("{drive}:\\")), format!("{drive}:/"))
    } else if field.len() >= 2 && is_sep(field[0].0) && is_sep(field[1].0) {
        // UNC `//server/share/...` or `\\server\share\...`
        idx = 2;
        let s1_start = idx;
        while idx < field.len() && !is_sep(field[idx].0) {
            idx += 1;
        }
        let s1 = &field[s1_start..idx];
        while idx < field.len() && is_sep(field[idx].0) {
            idx += 1;
        }
        let s2_start = idx;
        while idx < field.len() && !is_sep(field[idx].0) {
            idx += 1;
        }
        let s2 = &field[s2_start..idx];
        while idx < field.len() && is_sep(field[idx].0) {
            idx += 1;
        }
        if s1.is_empty()
            || s2.is_empty()
            || field_has_unquoted_glob(s1)
            || field_has_unquoted_glob(s2)
        {
            return Ok(Vec::new());
        }
        let srv: String = s1.iter().map(|&(c, _)| c).collect();
        let shr: String = s2.iter().map(|&(c, _)| c).collect();
        (
            PathBuf::from(format!("\\\\{srv}\\{shr}\\")),
            format!("//{srv}/{shr}/"),
        )
    } else if field.len() >= 3
        && field[0].0 == '/'
        && field[1].0.is_ascii_alphabetic()
        && is_sep(field[2].0)
    {
        // MSYS drive path `/c/...` (consistent with `normalize_windows_path`)
        let raw_drive = field[1].0;
        let drive = raw_drive.to_ascii_uppercase();
        idx = 2;
        while idx < field.len() && is_sep(field[idx].0) {
            idx += 1;
        }
        (
            PathBuf::from(format!("{drive}:\\")),
            format!("/{raw_drive}/"),
        )
    } else if !field.is_empty() && is_sep(field[0].0) {
        while idx < field.len() && is_sep(field[idx].0) {
            idx += 1;
        }
        let cwd_drive = match frame.cwd.components().next() {
            Some(std::path::Component::Prefix(cp)) => match cp.kind() {
                std::path::Prefix::Disk(d) | std::path::Prefix::VerbatimDisk(d) => Some(d as char),
                _ => None,
            },
            _ => None,
        };
        let root_dir = match cwd_drive {
            Some(d) => PathBuf::from(format!("{d}:\\")),
            None => PathBuf::from("\\"),
        };
        (root_dir, "/".to_string())
    } else if field.len() >= 2 && field[0].0.is_ascii_alphabetic() && field[1].0 == ':' {
        let drive = field[0].0;
        idx = 2;
        let same_drive = match frame.cwd.components().next() {
            Some(std::path::Component::Prefix(cp)) => match cp.kind() {
                std::path::Prefix::Disk(d) | std::path::Prefix::VerbatimDisk(d) => {
                    (d as char).eq_ignore_ascii_case(&drive)
                }
                _ => false,
            },
            _ => false,
        };
        let dir = if same_drive {
            frame.cwd.clone()
        } else {
            PathBuf::from(format!("{drive}:."))
        };
        (dir, format!("{drive}:"))
    } else {
        (frame.cwd.clone(), String::new())
    };

    let trailing_slash = idx < field.len() && field.last().is_some_and(|&(c, _)| is_sep(c));
    let mut segments: Vec<&[(char, bool)]> = Vec::new();
    let mut seg_start = idx;
    let mut pos = idx;
    while pos < field.len() {
        if is_sep(field[pos].0) {
            if pos > seg_start {
                segments.push(&field[seg_start..pos]);
            }
            pos += 1;
            seg_start = pos;
        } else {
            pos += 1;
        }
    }
    if pos > seg_start {
        segments.push(&field[seg_start..pos]);
    }
    if segments.is_empty() {
        return Ok(Vec::new());
    }

    let join_disp = |prefix: &str, name: &str| -> String {
        if prefix.is_empty() {
            name.to_string()
        } else if prefix.ends_with('/') || prefix.ends_with(':') {
            format!("{prefix}{name}")
        } else {
            format!("{prefix}/{name}")
        }
    };

    // Collapse all leading literal segments BEFORE the first glob segment into `start_dir` so
    // an absolute glob inside `--root D` (`cat <"D"/fi*`) validates `start_dir` directly against
    // `--root` instead of rejecting drive ancestors (`C:\Users`, etc.) above `D`, while still
    // rejecting globs whose enumeration directory escapes `--root` (e.g., `parent/root*`).
    let first_glob = segments
        .iter()
        .position(|seg| field_has_unquoted_glob(seg))
        .unwrap_or(segments.len());

    let mut start_dir = base_dir;
    let mut start_disp = disp_prefix;
    for seg in &segments[..first_glob] {
        let lit: String = seg.iter().map(|&(c, _)| c).collect();
        start_dir.push(&lit);
        start_disp = join_disp(&start_disp, &lit);
    }

    if let Some(root) = frame.root.as_deref() {
        let resolved = super::fence::resolve_arg_path(&frame.cwd, &start_dir.to_string_lossy());
        if super::fence::check_path_within_clean_root(root, &resolved, PathAccess::Read).is_err() {
            return Err(format!(
                "[blocked by --root: glob '{plain}' escapes allowed root '{}']",
                root.display()
            ));
        }
    }

    if first_glob >= segments.len() || !start_dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut frontier: Vec<(PathBuf, String)> = vec![(start_dir, start_disp)];
    for (s_idx, seg) in segments[first_glob..].iter().enumerate() {
        let is_last = first_glob + s_idx + 1 == segments.len();
        let must_be_dir = !is_last || trailing_slash;
        let mut next_frontier: Vec<(PathBuf, String)> = Vec::new();
        if !field_has_unquoted_glob(seg) {
            let lit: String = seg.iter().map(|&(c, _)| c).collect();
            for (dir_path, disp) in frontier {
                let next_path = dir_path.join(&lit);
                if let Some(root) = frame.root.as_deref() {
                    let resolved =
                        super::fence::resolve_arg_path(&frame.cwd, &next_path.to_string_lossy());
                    if super::fence::check_path_within_clean_root(root, &resolved, PathAccess::Read)
                        .is_err()
                    {
                        return Err(format!(
                            "[blocked by --root: glob '{plain}' escapes allowed root '{}']",
                            root.display()
                        ));
                    }
                }
                let ok = if must_be_dir {
                    next_path.is_dir()
                } else {
                    next_path.symlink_metadata().is_ok()
                };
                if ok {
                    next_frontier.push((next_path, join_disp(&disp, &lit)));
                }
            }
        } else {
            let atoms = compile_glob_segment(seg);
            // POSIX 2.13.3: a leading `.` in a filename MUST be matched by a literal `.`
            // (never by `*`, `?`, or `[.]`).
            let allow_leading_dot = seg.first().is_some_and(|&(c, _)| c == '.');
            for (dir_path, disp) in frontier {
                let Ok(rd) = std::fs::read_dir(&dir_path) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') && !allow_leading_dot {
                        continue;
                    }
                    if !glob_atoms_match(&atoms, &name) {
                        continue;
                    }
                    let next_path = dir_path.join(&name);
                    if must_be_dir && !next_path.is_dir() {
                        continue;
                    }
                    if ctx
                        .resolve_path(&frame.cwd, &next_path.to_string_lossy(), PathAccess::Read)
                        .is_err()
                    {
                        continue;
                    }
                    next_frontier.push((next_path, join_disp(&disp, &name)));
                    if next_frontier.len() >= MAX_GLOB_MATCHES {
                        break;
                    }
                }
                if next_frontier.len() >= MAX_GLOB_MATCHES {
                    break;
                }
            }
        }
        frontier = next_frontier;
        if frontier.is_empty() {
            return Ok(Vec::new());
        }
    }

    let mut matches: Vec<String> = frontier
        .into_iter()
        .map(|(_, mut disp)| {
            if trailing_slash && !disp.ends_with('/') {
                disp.push('/');
            }
            disp
        })
        .collect();
    matches.sort();
    matches.dedup();
    Ok(matches)
}

/// The text of `bytes` for a variable. The warning about lost bytes counts what was no text.
fn variable_text(bytes: &[u8], frame: &PlanFrame) -> String {
    let lost = bytes.utf8_chunks().filter(|c| !c.invalid().is_empty()).count();
    frame.exec_ctx().record_lossy_replacements(lost);
    String::from_utf8_lossy(bytes).into_owned()
}

fn eval_cmd_subst(
    inner: &str,
    frame: &mut PlanFrame,
    parent_sink: &mut OutputBuf,
) -> Result<String, String> {
    if frame.call_depth >= MAX_CALL_DEPTH {
        return Err(format!(
            "shell parse error: command substitution depth exceeded ({MAX_CALL_DEPTH})"
        ));
    }
    let mut stmts = parse_script(inner)?;
    // `$(<file)` is Bash's short form of `$(cat <file)`. Elsewhere a bare `<file` prints nothing.
    if let [Stmt::Simple(cmd)] = stmts.as_mut_slice() {
        if cmd.items.is_empty() && matches!(cmd.redirects[..], [PlanRedir::InFile(_)]) {
            cmd.items = ["command", "cat"].map(|w| SimpleItem::Word(w.to_string())).into();
        }
    }
    let (stdout, status) = capture_with_status(&stmts, frame, parent_sink)?;
    frame.cmd_subst_count = frame.cmd_subst_count.saturating_add(1);
    frame.last_status = status;
    let mut s = variable_text(&stdout, frame);
    s.retain(|c| c != '\0');
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    Ok(s)
}

/// Runs the commands of `< <(...)`; their status is not visible to the script.
fn capture_stmts(
    stmts: &[Stmt],
    frame: &mut PlanFrame,
    parent_sink: &mut OutputBuf,
) -> Result<Vec<u8>, String> {
    capture_with_status(stmts, frame, parent_sink).map(|(out, _)| out)
}

fn capture_with_status(
    stmts: &[Stmt],
    frame: &mut PlanFrame,
    parent_sink: &mut OutputBuf,
) -> Result<(Vec<u8>, i32), String> {
    let mut sub = frame.clone();
    // Capture stdout inside `$(...)`, while forwarding stderr LIVE to `parent_sink.live_stderr`
    // (or capturing into `sub_sink.stderr` and forwarding to `parent_sink` when buffered)
    // and keeping session `active_jobs`/`shutdown_event` wired so kill cancels child jobs too.
    let sub_err = parent_sink.fork_stderr_channel();
    let live_err = sub_err.cb;
    if let Some(ref orig_sess) = frame.session {
        let err_cb = live_err.clone();
        sub.session = Some(SessionRuntime {
            live_sink: Arc::new(move |chunk: &[u8], is_stderr: bool| {
                if is_stderr {
                    if let Some(ref cb) = err_cb {
                        cb(chunk);
                    }
                }
            }),
            active_jobs: orig_sess.active_jobs.clone(),
            shutdown_event: orig_sess.shutdown_event.clone(),
        });
    } else {
        sub.session = None;
    }
    sub.call_depth += 1;
    sub.enter_subshell();
    sub.state.output_is_data = true;
    sub.errexit = false;
    let mut sub_sink = OutputBuf::new(runner_win::MAX_PIPE_CAPTURE_BYTES, None, live_err);
    sub_sink.stderr_file = sub_err.file;
    sub_sink.stderr_append_file_id = sub_err.append_file_id;
    sub_sink.stderr_write_err = sub_err.write_err;
    let mut lent = parent_sink.subst_stdin.take();
    let res = eval_stmt_list(stmts, &mut sub, lent.as_mut(), &mut sub_sink);
    let res = res.and_then(|flow| {
        sub.finish_with(&flow);
        run_exit_trap(&mut sub, &mut sub_sink)
    });
    parent_sink.subst_stdin = lent;
    note_nested_truncation(
        &frame.stats,
        "$(...)",
        sub_sink.drops.get(0),
        sub_sink.drops.get(1),
    );
    // Always forward buffered stderr BEFORE propagating any runtime error.
    if parent_sink.live_stderr.is_none() && !sub_sink.stderr.is_empty() {
        parent_sink.push_stderr(&sub_sink.stderr);
    }
    res?;
    Ok((sub_sink.stdout, sub.last_status))
}

// ============================================================================
// Integer Arithmetic Evaluator (`$((...))` and array indices)
// ============================================================================

/// Returns true if an arithmetic expression contains any variable identifier or `$` expansion,
/// distinguishing runtime variable arithmetic failures from pure-constant parse-time errors.
fn arith_expr_is_dynamic(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'$' {
            return true;
        }
        if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
            i += 2;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            return true;
        }
        i += 1;
    }
    false
}

/// The shell's variables, for the arithmetic parser.
struct ShellVars<'a> {
    frame: &'a mut PlanFrame,
    sink: &'a mut OutputBuf,
}

impl ArithScope for ShellVars<'_> {
    fn key(&mut self, name: &str, subscript: &str) -> Result<String, String> {
        array_key(name, subscript, self.frame, self.sink)
    }

    fn read(&mut self, name: &str, key: Option<&str>) -> Result<Option<String>, String> {
        let value = match key {
            Some(key) => return Ok(array_element(name, key, self.frame)),
            None => self.frame.get_var(name),
        };
        if value.is_none() && self.frame.state.nounset {
            return Err(unbound(name));
        }
        Ok(value)
    }

    fn store(&mut self, name: &str, key: Option<&str>, val: i64) -> Result<(), String> {
        match key {
            Some(key) => store_element(name, key.to_string(), val.to_string(), self.frame)?,
            None => self.frame.set_var(name, val.to_string()),
        }
        Ok(())
    }
}

/// Expands `$((...))`, `$(...)`, `${...}` and `$var` in an arithmetic expression and evaluates it.
/// A subscript is left as it is: it is expanded once, when its element is read.
fn eval_arith(expr: &str, frame: &mut PlanFrame, sink: &mut OutputBuf) -> Result<i64, String> {
    if frame.state.arith_depth >= MAX_ARITH_DEPTH {
        return Err(format!(
            "{RUNTIME_ARITH_ERR_PREFIX}arithmetic recursion limit exceeded"
        ));
    }
    frame.state.arith_depth += 1;
    let res = eval_arith_expanded(expr, frame, sink);
    frame.state.arith_depth -= 1;
    res
}

fn eval_arith_expanded(
    expr: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<i64, String> {
    let is_dynamic = arith_expr_is_dynamic(expr);
    let bytes = expr.as_bytes();
    let mut out = String::with_capacity(expr.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"$((") {
            let end = scan_arith_end(expr, i + 3)?;
            let val = eval_arith(&expr[i + 3..end - 2], frame, sink)?;
            out.push_str(&val.to_string());
            i = end;
        } else if rest.starts_with(b"$(") {
            let (inner, end) = scan_paren_body(expr, i + 2)?;
            let sub = eval_cmd_subst(&inner, frame, sink)?;
            out.push_str(sub.trim());
            i = end;
        } else if let (b'`', Some(end)) = (rest[0], find_backtick_close(bytes, i)) {
            let inner = unescape_backtick_body(&expr[i + 1..end], false);
            out.push_str(eval_cmd_subst(&inner, frame, sink)?.trim());
            i = end + 1;
        } else if rest.starts_with(b"${") {
            let end = find_brace_close(expr, i + 2)
                .ok_or_else(|| "shell parse error: unclosed `${` in arithmetic".to_string())?;
            let vals = eval_param_expr(&expr[i + 2..end], frame, sink)?;
            out.push_str(&vals.join(" "));
            i = end + 1;
        } else if rest[0] == b'$' && rest.len() > 1 {
            let (val, next_i) = eval_simple_dollar(expr, i + 1, frame);
            let trimmed = val.trim();
            out.push_str(if trimmed.is_empty() { "0" } else { trimmed });
            i = next_i;
        } else if rest[0] == b'"' {
            i += 1;
        } else if let (b'[', Some(end)) = (rest[0], subscript_end(expr, i + 1)) {
            out.push_str(&expr[i..end]);
            i = end;
        } else {
            let ch = expr[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    check_unbound(frame)?;
    eval_arith_in(&out, &mut ShellVars { frame, sink }).map_err(|e| {
        if e.starts_with(RUNTIME_ARITH_ERR_PREFIX) || e.starts_with(FATAL_EXPANSION_PREFIX) {
            e
        } else if is_dynamic || super::preprocess::validate_arith_syntax(&out).is_ok() {
            format!("{RUNTIME_ARITH_ERR_PREFIX}{e}")
        } else {
            format!("shell parse error: {e}")
        }
    })
}

fn eval_arith_or_zero(
    expr: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<i64, String> {
    if expr.trim().is_empty() {
        return Ok(0);
    }
    eval_arith(expr, frame, sink)
}

// ============================================================================
// Word preparation: braces, `~`, and unquoted Windows paths
// ============================================================================

/// Brace expansion of one raw word (`{a,b}`, `{1..5}`, `{a..e..2}`), quotes included.
fn expand_braces(word: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !word.contains('{') || !(word.contains(',') || word.contains("..")) {
        return vec![word.to_string()];
    }
    expand_braces_into(word, &mut out, 0);
    out
}

const MAX_BRACE_WORDS: usize = 100_000;

/// Index after a quoted, escaped or `$`-expansion element at `i`, if one starts there.
fn skip_opaque(word: &str, i: usize) -> Option<usize> {
    let bytes = word.as_bytes();
    let end = match bytes[i] {
        b'\\' => i + 2,
        b'\'' => i + 2 + memchr::memchr(b'\'', &bytes[i + 1..])?,
        b'"' => {
            let mut k = i + 1;
            while k < bytes.len() && bytes[k] != b'"' {
                k = match bytes[k] {
                    b'\\' => k + 2,
                    b'$' => skip_opaque(word, k).unwrap_or(k + 1),
                    _ => k + 1,
                };
            }
            k + 1
        }
        b'$' if bytes[i..].starts_with(b"${") => find_brace_close(word, i + 2)? + 1,
        b'$' if bytes[i..].starts_with(b"$((") => scan_arith_end(word, i + 3).ok()?,
        b'$' if bytes[i..].starts_with(b"$(") => scan_paren_body(word, i + 2).ok()?.1,
        _ => return None,
    };
    Some(end.min(bytes.len()))
}

fn expand_braces_into(word: &str, out: &mut Vec<String>, depth: usize) {
    let bytes = word.as_bytes();
    let mut open = 0usize;
    while open < bytes.len() && depth <= MAX_PARSE_DEPTH && out.len() < MAX_BRACE_WORDS {
        if let Some(next) = skip_opaque(word, open) {
            open = next;
            continue;
        }
        if bytes[open] != b'{' {
            open += 1;
            continue;
        }
        let mut commas = Vec::new();
        let mut nesting = 0usize;
        let mut close = None;
        let mut k = open + 1;
        while k < bytes.len() {
            if let Some(next) = skip_opaque(word, k) {
                k = next;
                continue;
            }
            match bytes[k] {
                b'{' => nesting += 1,
                b'}' if nesting == 0 => {
                    close = Some(k);
                    break;
                }
                b'}' => nesting -= 1,
                b',' if nesting == 0 => commas.push(k),
                _ => {}
            }
            k += 1;
        }
        let Some(close) = close else {
            open += 1;
            continue;
        };
        let (pre, post) = (&word[..open], &word[close + 1..]);
        let mut middles = Vec::new();
        if commas.is_empty() {
            match brace_sequence(&word[open + 1..close]) {
                Some(seq) => middles = seq,
                None => {
                    open += 1;
                    continue;
                }
            }
        } else {
            let mut from = open + 1;
            for end in commas.into_iter().chain(std::iter::once(close)) {
                expand_braces_into(&word[from..end], &mut middles, depth + 1);
                from = end + 1;
            }
        }
        let mut tails = Vec::new();
        expand_braces_into(post, &mut tails, depth + 1);
        for m in &middles {
            for t in &tails {
                if out.len() < MAX_BRACE_WORDS {
                    out.push(format!("{pre}{m}{t}"));
                }
            }
        }
        return;
    }
    out.push(word.to_string());
}

fn brace_sequence(body: &str) -> Option<Vec<String>> {
    let parts: Vec<&str> = body.split("..").collect();
    let (from, to, step) = match parts.as_slice() {
        [a, b] => (*a, *b, 1i64),
        [a, b, s] => (*a, *b, s.parse::<i64>().ok()?),
        _ => return None,
    };
    let step = step.unsigned_abs().max(1) as usize;
    let mut out = Vec::new();
    if let (Ok(a), Ok(b)) = (from.parse::<i64>(), to.parse::<i64>()) {
        if a.abs_diff(b) / step as u64 >= MAX_BRACE_WORDS as u64 {
            return None;
        }
        let padded = |s: &str| {
            let digits = s.trim_start_matches('-');
            digits.len() > 1 && digits.starts_with('0')
        };
        let width = if padded(from) || padded(to) {
            from.len().max(to.len())
        } else {
            0
        };
        let mut push = |v: i64| out.push(format!("{v:0width$}"));
        if a <= b {
            (a..=b).step_by(step).for_each(&mut push);
        } else {
            (b..=a).rev().step_by(step).for_each(&mut push);
        }
        return Some(out);
    }
    let (&[a], &[b]) = (from.as_bytes(), to.as_bytes()) else {
        return None;
    };
    if !a.is_ascii_alphabetic() || !b.is_ascii_alphabetic() {
        return None;
    }
    let mut push = |v: u8| out.push((v as char).to_string());
    if a <= b {
        (a..=b).step_by(step).for_each(&mut push);
    } else {
        (b..=a).rev().step_by(step).for_each(&mut push);
    }
    Some(out)
}

/// Applies the two rewrites that depend on where a word starts: `~`, and unquoted Windows
/// paths, whose backslashes bash would drop (`C:\dir\file`, `.\tool.cmd`, `sub\file`).
/// `is_path` is false for words that are patterns or program text.
fn prepare_word<'a>(raw: &'a str, is_path: bool, frame: &PlanFrame) -> std::borrow::Cow<'a, str> {
    if starts_with_home(raw) {
        if let Some(home) = frame.get_var("HOME") {
            let rest = raw[1..].replace('\\', "/");
            return format!("{}{rest}", shell_single_quote(&home)).into();
        }
    }
    if !is_path || !raw.contains('\\') {
        return raw.into();
    }
    // `--flag=C:\dir` and `name=C:\dir` hold the path after the `=`.
    let start = match raw.find('=') {
        Some(eq) if !raw[..eq].contains(['\\', '\'', '"', '$', '/']) => eq + 1,
        _ => 0,
    };
    let word = &raw[start..];
    let bytes = word.as_bytes();
    let literal_end = word.find(['\'', '"']).unwrap_or(word.len());
    let head = &word[..literal_end];
    let absolute = raw.starts_with('%')
        || (bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":\\")
        || (head.starts_with("\\\\")
            && head[2..].starts_with(|c: char| c.is_ascii_alphanumeric())
            && head[2..].contains('\\'));
    let dotted = head.starts_with(".\\") || head.starts_with("..\\");
    if !absolute && !dotted && !names_existing_dir(head, frame) {
        return raw.into();
    }
    let mut out = String::with_capacity(raw.len());
    out.push_str(&raw[..start]);
    let mut chars = head.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            // An escaped space or bracket stays escaped: `C:\Program\ Files`.
            ('\\', Some(' ' | '(' | ')' | '&' | ';' | '$')) => {
                out.push('\\');
                out.extend(chars.next());
            }
            ('\\', _) => out.push('/'),
            _ => out.push(c),
        }
    }
    out.push_str(&word[literal_end..]);
    out.into()
}

/// Whether a word starts with a `~` that means the home folder.
fn starts_with_home(word: &str) -> bool {
    word.starts_with('~') && matches!(word.as_bytes().get(1), None | Some(b'/' | b'\\' | b':'))
}

/// `PATH=$PATH:~/bin`: in a value, a `~` after an unquoted `:` is the home folder too.
fn expand_later_tildes<'a>(raw: &'a str, frame: &PlanFrame) -> std::borrow::Cow<'a, str> {
    let home = match raw.contains(":~") {
        true => frame.get_var("HOME"),
        false => None,
    };
    let Some(home) = home else {
        return raw.into();
    };
    let (mut out, mut i, mut after_colon) = (String::new(), 0usize, false);
    while i < raw.len() {
        let opaque = skip_opaque(raw, i);
        let end = opaque.unwrap_or_else(|| i + raw[i..].chars().next().map_or(1, char::len_utf8));
        if after_colon && starts_with_home(&raw[i..]) {
            out.push_str(&shell_single_quote(&home));
        } else {
            out.push_str(&raw[i..end]);
        }
        after_colon = opaque.is_none() && &raw[i..end] == ":";
        i = end;
    }
    out.into()
}

/// Expands `%NAME%` in a program's name, as cmd.exe would, when the variable exists.
fn expand_percent_names(program: &mut String, frame: &PlanFrame) {
    let mut from = 0usize;
    while let Some(open) = program[from..].find('%').map(|i| from + i) {
        let Some(close) = program[open + 1..].find('%').map(|i| open + 1 + i) else {
            return;
        };
        let name = program[open + 1..close].to_ascii_uppercase();
        let found = frame
            .env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&name));
        match found {
            Some((_, value)) if !name.is_empty() => {
                let value = value.to_string_lossy().into_owned();
                program.replace_range(open..=close, &value);
                from = open + value.len();
            }
            _ => from = close,
        }
    }
}

/// Whether `sub\file` was meant as a path: its folder exists, and the name bash would read
/// (`subfile`) does not.
fn names_existing_dir(word: &str, frame: &PlanFrame) -> bool {
    if word.contains(['$', '`', '*', '?', '[', '/']) || word.starts_with(['\\', '-']) {
        return false;
    }
    let plain_name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '-');
    if !word.split('\\').all(|part| part.starts_with(plain_name)) {
        return false;
    }
    let ctx = frame.exec_ctx();
    let resolve = |raw: &str| ctx.resolve_path(&frame.cwd, raw, PathAccess::Read).ok();
    let parent = word.rfind('\\').map(|i| &word[..i]);
    parent.and_then(resolve).is_some_and(|p| p.is_dir())
        && !resolve(&word.replace('\\', "")).is_some_and(|p| p.exists())
}

/// Expands the value of an assignment: no field splitting, no globbing.
fn expand_assign_value(
    raw: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<String, String> {
    let raw = expand_later_tildes(raw, frame);
    let word = prepare_word(&raw, true, frame).into_owned();
    expand_word_scalar(&word, frame, sink)
}

/// Expands a word of a `for` list or array literal: braces, `~`, expansions and globs.
fn expand_list_word(
    raw: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in expand_braces(raw) {
        let word = prepare_word(&part, true, frame).into_owned();
        out.extend(expand_word_to_fields(&word, frame, true, sink)?);
    }
    Ok(out)
}

// ============================================================================
// `[[ ... ]]`
// ============================================================================

fn eval_cond(expr: &CondExpr, frame: &mut PlanFrame, sink: &mut OutputBuf) -> Result<bool, String> {
    match expr {
        CondExpr::Or(a, b) => Ok(eval_cond(a, frame, sink)? || eval_cond(b, frame, sink)?),
        CondExpr::And(a, b) => Ok(eval_cond(a, frame, sink)? && eval_cond(b, frame, sink)?),
        CondExpr::Not(a) => Ok(!eval_cond(a, frame, sink)?),
        CondExpr::Unary(op, word) => {
            if matches!(op.as_str(), "-v" | "-o") {
                let name = expand_word_scalar(word, frame, sink)?;
                return match op.as_str() {
                    "-v" => variable_is_set(&name, frame, sink),
                    _ => Ok(option_is_on(&name, frame)),
                };
            }
            let is_path = !matches!(op.as_str(), "-n" | "-z");
            let word = prepare_word(word, is_path, frame).into_owned();
            let val = expand_word_scalar(&word, frame, sink)?;
            test_unary(op, &val, &frame.cwd, &frame.exec_ctx())
        }
        CondExpr::Binary(lhs, op, rhs) => {
            let is_path = matches!(op.as_str(), "-nt" | "-ot" | "-ef");
            let lhs = prepare_word(lhs, is_path, frame).into_owned();
            let left = expand_word_scalar(&lhs, frame, sink)?;
            match op.as_str() {
                "=" | "==" | "!=" => {
                    let pat = expand_word_to_quoted_pattern(rhs, frame, sink)?;
                    let extended = pat.windows(2).any(|w| {
                        matches!(w[0], ('@' | '+' | '!' | '?' | '*', false)) && w[1] == ('(', false)
                    });
                    if extended {
                        return Err(
                            "extended patterns such as `@(a|b)` are not supported by fastsh; use `=~`"
                                .to_string(),
                        );
                    }
                    let hit = glob_atoms_match(&compile_pattern_atoms(&pat), &left);
                    Ok(hit == (op != "!="))
                }
                "=~" => {
                    let pat = expand_word_to_quoted_pattern(rhs, frame, sink)?;
                    match_regex(&left, &pat, frame)
                }
                _ => {
                    let rhs = prepare_word(rhs, is_path, frame).into_owned();
                    let right = expand_word_scalar(&rhs, frame, sink)?;
                    match op.as_str() {
                        "<" => Ok(left < right),
                        ">" => Ok(left > right),
                        "-nt" | "-ot" | "-ef" => {
                            test_binary(&left, op, &right, &frame.cwd, &frame.exec_ctx())
                        }
                        _ => {
                            let l = eval_arith_or_zero(&left, frame, sink)?;
                            let r = eval_arith_or_zero(&right, frame, sink)?;
                            Ok(match op.as_str() {
                                "-eq" => l == r,
                                "-ne" => l != r,
                                "-lt" => l < r,
                                "-le" => l <= r,
                                "-gt" => l > r,
                                _ => l >= r,
                            })
                        }
                    }
                }
            }
        }
    }
}

fn variable_is_set(
    name: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<bool, String> {
    let Some((base, idx)) = parse_indexed_lhs(name) else {
        return Ok(frame.get_var(name).is_some());
    };
    let elements = frame.array_elements(base);
    if matches!(idx, "@" | "*") && !frame.state.assoc.contains_key(base) {
        return Ok(!elements.is_empty());
    }
    // The key in `-v "m[$k]"` is already expanded. `-v 'm[$k]'` leaves that to the test.
    if elements.iter().any(|(k, _)| k == idx) {
        return Ok(true);
    }
    if frame.state.assoc.contains_key(base) && !idx.contains(['$', '"', '\'']) {
        return Ok(false);
    }
    let key = array_key(base, idx, frame, sink)?;
    Ok(array_element(base, &key, frame).is_some())
}

fn option_is_on(name: &str, frame: &PlanFrame) -> bool {
    match name {
        "pipefail" => frame.pipefail,
        "errexit" => frame.errexit,
        "nounset" => frame.state.nounset,
        "xtrace" => frame.state.xtrace,
        "errtrace" => frame.state.errtrace,
        "braceexpand" | "hashall" => true,
        _ => false,
    }
}

/// Answers the tests of `[` that need the shell: `-v NAME` and `-o OPTION`. The result has
/// `-n 1` or `-n ""` in their place.
fn answer_shell_tests(
    args: &[String],
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<Option<Vec<String>>, String> {
    let end = args.len() - usize::from(args[0] == "[");
    let mut out = args.to_vec();
    for i in 1..end.saturating_sub(1) {
        let starts = i == 1 || matches!(args[i - 1].as_str(), "!" | "(" | "-a");
        let compares = i + 2 < end && is_cond_binary_op(&args[i + 1]);
        let on = match args[i].as_str() {
            _ if !starts || compares => continue,
            "-v" => variable_is_set(&args[i + 1], frame, sink)?,
            "-o" => option_is_on(&args[i + 1], frame),
            _ => continue,
        };
        out[i] = "-n".to_string();
        out[i + 1] = if on { "1" } else { "" }.to_string();
    }
    Ok((out != args).then_some(out))
}

/// Converts an extended regular expression to the matcher's syntax. Quoted characters match
/// themselves; inside `[...]` a backslash is an ordinary character.
fn translate_regex(pat: &[(char, bool)]) -> String {
    let mut out = String::new();
    let push_literal = |out: &mut String, c: char| {
        if c.is_ascii_punctuation() {
            out.push('\\');
        }
        out.push(c);
    };
    let mut i = 0usize;
    while i < pat.len() {
        let (c, quoted) = pat[i];
        i += 1;
        if quoted {
            push_literal(&mut out, c);
            continue;
        }
        if c == '\\' && i < pat.len() {
            out.push('\\');
            out.push(pat[i].0);
            i += 1;
            continue;
        }
        if c != '[' {
            out.push(c);
            continue;
        }
        out.push('[');
        if pat.get(i).is_some_and(|p| p.0 == '^') {
            out.push('^');
            i += 1;
        }
        let first = i;
        while i < pat.len() && (pat[i].0 != ']' || i == first) {
            let c = pat[i].0;
            if c == '['
                && pat
                    .get(i + 1)
                    .is_some_and(|p| matches!(p.0, ':' | '.' | '='))
            {
                let end = (i + 2..pat.len())
                    .find(|&k| pat[k].0 == ']')
                    .unwrap_or(pat.len() - 1);
                out.extend(pat[i..=end].iter().map(|p| p.0));
                i = end + 1;
                continue;
            }
            if matches!(c, '[' | ']' | '\\' | '&' | '~') {
                out.push('\\');
            }
            out.push(c);
            i += 1;
        }
        if i < pat.len() {
            out.push(']');
            i += 1;
        }
    }
    out
}

const COND_REGEX_CACHE_CAP: usize = 64;

fn match_regex(text: &str, pat: &[(char, bool)], frame: &mut PlanFrame) -> Result<bool, String> {
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, grep_regex::RegexMatcher>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    let source = translate_regex(pat);
    let (hit, elems) = CACHE.with(|cache| -> Result<(bool, Vec<String>), String> {
        let mut map = cache.borrow_mut();
        if !map.contains_key(&source) {
            let compiled = grep_regex::RegexMatcherBuilder::new()
                .dot_matches_new_line(true)
                .build(&source)
                .map_err(|_| {
                    let shown: String = pat.iter().map(|p| p.0).collect();
                    format!("invalid regular expression `{shown}`")
                })?;
            if map.len() >= COND_REGEX_CACHE_CAP {
                map.clear();
            }
            map.insert(source.clone(), compiled);
        }
        let matcher = map.get(&source).expect("regex just inserted");
        let mut caps = matcher
            .new_captures()
            .map_err(|e| format!("regular expression: {e}"))?;
        let hit = matcher
            .captures(text.as_bytes(), &mut caps)
            .map_err(|e| format!("regular expression: {e}"))?;
        let groups = if hit { caps.len() } else { 0 };
        let elems = (0..groups)
            .map(|g| {
                caps.get(g)
                    .map_or("", |m| &text[m.start()..m.end()])
                    .to_string()
            })
            .collect();
        Ok((hit, elems))
    })?;
    frame.set_array("BASH_REMATCH", elems);
    Ok(hit)
}

// ============================================================================
// Statement Evaluator
// ============================================================================

fn eval_stmt_list(
    stmts: &[Stmt],
    frame: &mut PlanFrame,
    mut stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<Flow, String> {
    for st in stmts {
        if frame.is_aborted() {
            frame.last_status = 124;
            return Ok(Flow::Exit(124));
        }
        frame.state.failure_exempt = false;
        let flow = match eval_stmt(st, frame, stdin.as_deref_mut(), sink) {
            Ok(flow) => flow,
            Err(e) => match e.strip_prefix(FATAL_EXPANSION_PREFIX) {
                Some(msg) => {
                    sink.push_stderr(format!("{msg}\n").as_bytes());
                    frame.last_status = 1;
                    Flow::Exit(1)
                }
                None => return Err(e),
            },
        };
        let Flow::Next = flow else {
            return Ok(flow);
        };
        settle_exemption(st, frame);
        let counts = frame.last_status != 0
            && frame.state.errexit_ignored == 0
            && !frame.state.failure_exempt;
        if counts {
            let status = frame.last_status;
            if let Some(cmd) = frame.state.err_trap.take() {
                let body = parse_script(&cmd)?;
                let flow = eval_stmt_list(&body, frame, stdin.as_deref_mut(), sink)?;
                frame.state.err_trap = Some(cmd);
                if !matches!(flow, Flow::Next) {
                    return Ok(flow);
                }
                frame.last_status = status;
            }
            if frame.errexit {
                return Ok(Flow::Exit(status));
            }
        }
    }
    Ok(Flow::Next)
}

/// Says whether `set -e` and `trap ... ERR` still have to look at the status of `stmt`. A group,
/// a loop or a condition has had its failures looked at inside. A function call, a subshell and
/// a pipeline count as one command of their own.
fn settle_exemption(stmt: &Stmt, frame: &mut PlanFrame) {
    match stmt {
        Stmt::Simple(_) | Stmt::Subshell(_) => frame.state.failure_exempt = false,
        Stmt::BraceGroup(_)
        | Stmt::For { .. }
        | Stmt::ForArith { .. }
        | Stmt::If { .. }
        | Stmt::While { .. }
        | Stmt::Case { .. } => frame.state.failure_exempt = true,
        Stmt::Pipeline { negated: false, stages } if stages.len() == 1 => {
            settle_exemption(&stages[0], frame);
        }
        _ => {}
    }
}

/// Runs the `trap ... EXIT` command once, with `$?` set to the status the shell ends with.
fn run_exit_trap(frame: &mut PlanFrame, sink: &mut OutputBuf) -> Result<(), String> {
    let Some(cmd) = frame.state.exit_trap.take() else {
        return Ok(());
    };
    if frame.is_aborted() {
        return Ok(());
    }
    let status = frame.last_status;
    frame.errexit = false;
    let body = parse_script(&cmd)?;
    frame.last_status = match eval_stmt_list(&body, frame, None, sink)? {
        Flow::Exit(c) => c,
        _ => status,
    };
    Ok(())
}

fn eval_stmt(
    stmt: &Stmt,
    frame: &mut PlanFrame,
    mut stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<Flow, String> {
    if frame.is_aborted() {
        frame.last_status = 124;
        return Ok(Flow::Exit(124));
    }
    match stmt {
        Stmt::BraceGroup(items) => eval_stmt_list(items, frame, stdin, sink),
        Stmt::Subshell(items) => {
            let mut child = frame.clone();
            child.enter_subshell();
            child.loop_depth = 0;
            let flow = eval_stmt_list(items, &mut child, stdin, sink)?;
            child.finish_with(&flow);
            run_exit_trap(&mut child, sink)?;
            frame.last_status = child.last_status;
            Ok(Flow::Next)
        }
        Stmt::AndOr { first, rest } => {
            frame.state.errexit_ignored += 1;
            let flow = eval_stmt(first, frame, stdin.as_deref_mut(), sink);
            frame.state.errexit_ignored -= 1;
            let flow = flow?;
            if !matches!(flow, Flow::Next) {
                return Ok(flow);
            }
            frame.state.failure_exempt = true;
            if frame.is_aborted() {
                frame.last_status = 130;
                return Ok(Flow::Exit(130));
            }
            for (idx, (op, rhs)) in rest.iter().enumerate() {
                let run_rhs = match op {
                    AndOrOp::And => frame.last_status == 0,
                    AndOrOp::Or => frame.last_status != 0,
                };
                if run_rhs {
                    if frame.is_aborted() {
                        frame.last_status = 130;
                        return Ok(Flow::Exit(130));
                    }
                    let is_last = idx + 1 == rest.len();
                    frame.state.failure_exempt = false;
                    frame.state.errexit_ignored += usize::from(!is_last);
                    let f = eval_stmt(rhs, frame, stdin.as_deref_mut(), sink);
                    frame.state.errexit_ignored -= usize::from(!is_last);
                    let f = f?;
                    if !matches!(f, Flow::Next) {
                        return Ok(f);
                    }
                    settle_exemption(rhs, frame);
                    if !is_last {
                        frame.state.failure_exempt = true;
                    }
                }
            }
            Ok(Flow::Next)
        }
        Stmt::Pipeline { negated, stages } => {
            if stages.len() == 1 {
                frame.state.errexit_ignored += usize::from(*negated);
                let flow = eval_stmt(&stages[0], frame, stdin, sink);
                frame.state.errexit_ignored -= usize::from(*negated);
                let flow = flow?;
                if !matches!(flow, Flow::Next) {
                    return Ok(flow);
                }
                if *negated {
                    frame.last_status = i32::from(frame.last_status == 0);
                    frame.state.failure_exempt = true;
                }
                return Ok(Flow::Next);
            }

            // Run all pipeline stages CONCURRENTLY connected by bounded in-memory byte channels,
            // so multi-stage streaming pipelines (`p1 | p2`) launch all children simultaneously,
            // stream live in sessions, and terminate cleanly on cancel/kill.
            // Preserve shared stdin if stage 0 does not read stdin (e.g. `{ echo hello | cat; cat; } <file`)
            // and clone shared OS file descriptors cleanly instead of draining unread bytes.
            let n = stages.len();
            let mut receivers: Vec<Option<StdinCursor>> = Vec::with_capacity(n);
            let mut senders: Vec<Option<std::sync::mpsc::SyncSender<Vec<u8>>>> = Vec::with_capacity(n);
            let mut stage0_moved = false;
            let stage0_stdin = match stdin.as_deref_mut() {
                Some(c) if stmt_may_read_stdin(&stages[0], frame) => {
                    match c.try_clone_file_for_child() {
                        // The idle CLI pipe moves over as it is, so that the stage decides.
                        Some(Ok(fh)) if matches!(c, StdinCursor::File { .. }) => {
                            Some(StdinCursor::from_file(fh))
                        }
                        Some(Err(e)) => {
                            sink.push_stderr(
                                format!("redirect input clone error: {e}\n").as_bytes(),
                            );
                            frame.last_status = 1;
                            return Ok(Flow::Next);
                        }
                        _ => {
                            stage0_moved = true;
                            Some(c.take())
                        }
                    }
                }
                _ => None,
            };
            let stage0_rest: Mutex<Option<StdinCursor>> = Mutex::new(None);
            receivers.push(stage0_stdin);
            for _ in 0..(n - 1) {
                let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
                senders.push(Some(tx));
                receivers.push(Some(StdinCursor::from_channel(rx)));
            }
            senders.push(None);

            let mut statuses = vec![0i32; n];
            let mut stage_errs: Vec<Vec<u8>> = vec![Vec::new(); n];
            let mut final_out: Vec<u8> = Vec::new();
            let mut first_err: Option<String> = None;

            let base_session = frame.session.clone();
            let base_drops = sink.drops.clone();

            // Give intermediate stages their own abort stats/event so broken-pipe (`tx.send` Err)
            // terminates an upstream producer immediately without aborting downstream stages or parent.
            let mut stage_stats_vec: Vec<Arc<ExecStats>> = Vec::with_capacity(n);
            let mut stage_events_vec: Vec<Option<Arc<OwnedHandle>>> = Vec::with_capacity(n);
            let mut stage_bp_vec: Vec<Arc<AtomicBool>> = Vec::with_capacity(n);
            for idx in 0..n {
                let is_last = idx + 1 == n;
                if is_last {
                    stage_stats_vec.push(frame.stats.clone());
                    stage_events_vec.push(frame.abort_event.clone());
                    stage_bp_vec.push(Arc::new(AtomicBool::new(false)));
                } else {
                    let st = Arc::new(ExecStats::default());
                    if frame.stats.abort_flag.load(Ordering::Acquire) {
                        st.abort_flag.store(true, Ordering::SeqCst);
                    }
                    let ev = runner_win::create_manual_reset_event().ok().map(Arc::new);
                    if st.abort_flag.load(Ordering::Acquire) {
                        if let Some(ref e) = ev {
                            runner_win::signal_event(e);
                        }
                    }
                    stage_stats_vec.push(st);
                    stage_events_vec.push(ev);
                    stage_bp_vec.push(Arc::new(AtomicBool::new(false)));
                }
            }

            std::thread::scope(|scope| {
                // Dropped by each stage when it ends, a panic included.
                let (running, all_ended) = std::sync::mpsc::channel::<()>();
                // Stages share the caller's runtime and its idle threads. Starting one per stage
                // costs more than most built-ins take.
                let shared = SharedStages::reserve(n);
                let runtime = shared
                    .as_ref()
                    .and_then(|_| tokio::runtime::Handle::try_current().ok());
                let mut handles = Vec::with_capacity(n);
                for idx in 0..n {
                    let stage = &stages[idx];
                    let mut stage_frame = frame.clone();
                    stage_frame.enter_subshell();
                    stage_frame.loop_depth = 0;
                    let stage0_rest = &stage0_rest;
                    let all_stats = &stage_stats_vec;
                    let is_last = idx + 1 == n;
                    if sink.stdout_file.is_some()
                        || !stages[idx + 1..]
                            .iter()
                            .all(|stage| only_shortens(stage, &frame.functions))
                    {
                        stage_frame.state.output_is_data = true;
                    }
                    if !is_last {
                        stage_frame
                            .parent_abort_flags
                            .push(frame.stats.abort_flag.clone());
                    }
                    stage_frame.stats = stage_stats_vec[idx].clone();
                    stage_frame.abort_event = stage_events_vec[idx].clone();
                    let mut stage_in = receivers[idx].take();
                    let stage_tx = senders[idx].take();
                    let p_out = if is_last {
                        sink.fork_stdout_channel()
                    } else {
                        ResolvedFdChannel {
                            cb: None,
                            file: None,
                            append_file_id: None,
                            write_err: None,
                        }
                    };
                    let p_err = sink.fork_stderr_channel();
                    let p_live_out = p_out.cb;
                    let p_out_file = p_out.file;
                    let p_out_append_id = p_out.append_file_id;
                    let p_out_write_err = p_out.write_err;
                    let p_live_err = p_err.cb;
                    let p_err_file = p_err.file;
                    let p_err_append_id = p_err.append_file_id;
                    let p_err_write_err = p_err.write_err;
                    let b_sess = base_session.clone();
                    let stage_drops = base_drops.clone();
                    let bp_flag = stage_bp_vec[idx].clone();
                    let st_stats_for_tx = stage_stats_vec[idx].clone();
                    let st_ev_for_tx = stage_events_vec[idx].clone();
                    let stage_running = running.clone();
                    let runtime = runtime.clone();

                    let thread = std::thread::Builder::new().stack_size(STAGE_STACK);
                    let h = thread
                        .spawn_scoped(scope, move || -> (usize, i32, Vec<u8>, Vec<u8>, Option<String>) {
                            let _stage_running = stage_running;
                            let _runtime = runtime.as_ref().map(|handle| handle.enter());
                            // Separate stdout and stderr live sinks:
                            // - Intermediate stage: stdout streams to `stage_tx` (aborting upstream on closed receiver);
                            //   stderr streams to parent live stderr if present, else buffers into `stage_buf.stderr`!
                            // - Final stage: inherits parent `live_stdout` and `live_stderr`.
                            let stage_live_out: Option<LeafChunkCb> = if let Some(tx) = stage_tx {
                                let bp_c = bp_flag.clone();
                                let st_c = st_stats_for_tx.clone();
                                let ev_c = st_ev_for_tx.clone();
                                Some(Arc::new(move |chunk: &[u8]| {
                                    if tx.send(chunk.to_vec()).is_err() {
                                        bp_c.store(true, Ordering::SeqCst);
                                        st_c.abort_flag.store(true, Ordering::SeqCst);
                                        if let Some(ref ev) = ev_c {
                                            runner_win::signal_event(ev);
                                        }
                                    }
                                }))
                            } else {
                                p_live_out.clone()
                            };
                            let stage_live_err: Option<LeafChunkCb> = p_live_err.clone();

                            // Keep `active_jobs` / `shutdown_event` wired on EVERY stage in session mode,
                            // routing stdout to `stage_live_out` and stderr to `stage_live_err`.
                            if let Some(ref sess) = b_sess {
                                let out_cb = stage_live_out.clone();
                                let err_cb = stage_live_err.clone();
                                let combined: LiveOutputFn =
                                    Arc::new(move |chunk: &[u8], is_stderr: bool| {
                                        if is_stderr {
                                            if let Some(ref cb) = err_cb {
                                                cb(chunk);
                                            }
                                        } else if let Some(ref cb) = out_cb {
                                            cb(chunk);
                                        }
                                    });
                                stage_frame.session = Some(SessionRuntime {
                                    live_sink: combined,
                                    active_jobs: sess.active_jobs.clone(),
                                    shutdown_event: sess.shutdown_event.clone(),
                                });
                            } else if !is_last {
                                stage_frame.session = None;
                            }

                            let mut stage_buf = OutputBuf::new(
                                runner_win::MAX_PIPE_CAPTURE_BYTES,
                                stage_live_out,
                                stage_live_err,
                            );
                            stage_buf.drops = stage_drops;
                            stage_buf.stdout_file = p_out_file;
                            stage_buf.stderr_file = p_err_file;
                            stage_buf.stdout_append_file_id = p_out_append_id;
                            stage_buf.stderr_append_file_id = p_err_append_id;
                            stage_buf.stdout_write_err = p_out_write_err;
                            stage_buf.stderr_write_err = p_err_write_err;
                            let (st, stage_err) = match eval_stmt(
                                stage,
                                &mut stage_frame,
                                stage_in.as_mut(),
                                &mut stage_buf,
                            ) {
                                Ok(flow) => {
                                    stage_frame.finish_with(&flow);
                                    let trap_err = run_exit_trap(&mut stage_frame, &mut stage_buf);
                                    let mut s = stage_frame.last_status;
                                    if trap_err.is_err() {
                                        s = 2;
                                    }
                                    if bp_flag.load(Ordering::Acquire) {
                                        s = 141;
                                    }
                                    (s, None)
                                }
                                Err(e) => match e.strip_prefix(FATAL_EXPANSION_PREFIX) {
                                    Some(msg) => {
                                        stage_buf.push_stderr(format!("{msg}\n").as_bytes());
                                        (1, None)
                                    }
                                    None => (2, Some(e)),
                                },
                            };
                            // The deadline may have ended this stage. The next one must not take
                            // that for the end of its input and start to work on it.
                            if stage_frame.deadline.is_some_and(|dl| Instant::now() >= dl) {
                                for st in all_stats {
                                    st.timed_out.store(true, Ordering::Release);
                                    st.abort_flag.store(true, Ordering::SeqCst);
                                }
                            }
                            // Explicitly drop stage_in + stage_buf + stage_frame BEFORE returning so
                            // `stage_tx` closes immediately (signaling EOF downstream) and `stage_in` drops
                            // immediately (signaling broken pipe upstream)!
                            let out_b = std::mem::take(&mut stage_buf.stdout);
                            let err_b = std::mem::take(&mut stage_buf.stderr);
                            if idx == 0 {
                                let mut slot =
                                    stage0_rest.lock().unwrap_or_else(|e| e.into_inner());
                                *slot = stage_in;
                            } else {
                                drop(stage_in);
                            }
                            drop(stage_buf);
                            drop(stage_frame);
                            (idx, st, out_b, err_b, stage_err)
                        })
                        .expect("start a thread for a pipeline stage");
                    handles.push(h);
                }
                drop(running);

                // Pass a cancel or timeout of the script on to the intermediate stages, whose
                // programs wait on their own events. Each stage also checks the parent flags.
                let ancestor_flags = frame.all_abort_flags();
                loop {
                    if frame.deadline.is_some_and(|dl| Instant::now() >= dl) {
                        frame.stats.timed_out.store(true, Ordering::Release);
                        frame.stats.abort_flag.store(true, Ordering::SeqCst);
                    }
                    if ancestor_flags.iter().any(|f| f.load(Ordering::Acquire)) {
                        // All of them know before the first one ends and closes its output.
                        for st in &stage_stats_vec[..n - 1] {
                            st.abort_flag.store(true, Ordering::SeqCst);
                        }
                        for ev in stage_events_vec[..n - 1].iter().flatten() {
                            runner_win::signal_event(ev);
                        }
                        break;
                    }
                    let ended = all_ended.recv_timeout(Duration::from_millis(10));
                    if ended == Err(RecvTimeoutError::Disconnected) {
                        break;
                    }
                }

                for h in handles {
                    match h.join() {
                        Ok((idx, st, out_b, err_b, stage_err)) => {
                            statuses[idx] = st;
                            stage_errs[idx] = err_b;
                            if idx + 1 == n {
                                final_out = out_b;
                            }
                            if let Some(e) = stage_err {
                                if first_err.is_none() {
                                    first_err = Some(e);
                                }
                            }
                        }
                        Err(_) => {
                            if first_err.is_none() {
                                first_err = Some("pipeline stage panicked".to_string());
                            }
                        }
                    }
                }
            });
            // What the first stage left unread still belongs to the commands after it.
            if stage0_moved {
                let rest = stage0_rest.into_inner().unwrap_or_else(|e| e.into_inner());
                if let (Some(c), Some(rest)) = (stdin, rest) {
                    *c = rest;
                }
            }

            // Propagate built-in/external/reaped telemetry from intermediate stages back to parent stats.
            for st in &stage_stats_vec[..n.saturating_sub(1)] {
                absorb_child_stats(&frame.stats, st);
            }

            // Always flush buffered stderr/stdout BEFORE returning any stage error.
            for eb in stage_errs {
                if !eb.is_empty() {
                    sink.push_stderr(&eb);
                }
            }
            if !final_out.is_empty() {
                sink.push_stdout(&final_out);
            }
            if let Some(e) = first_err {
                return Err(e);
            }

            frame.state.pipe_status.clone_from(&statuses);
            let mut code = if frame.pipefail {
                statuses
                    .iter()
                    .rev()
                    .copied()
                    .find(|&s| s != 0)
                    .unwrap_or(0)
            } else {
                statuses.last().copied().unwrap_or(0)
            };
            if code == 0 && !*negated {
                let hidden = stages.iter().zip(&statuses);
                if let Some(note) = hidden.filter_map(|(s, &st)| hidden_failure(s, st)).next() {
                    frame.stats.meta.lock().hidden_failure.get_or_insert(note);
                }
            }
            if *negated {
                code = i32::from(code == 0);
                frame.state.failure_exempt = true;
            }
            frame.last_status = code;
            if frame.is_aborted() {
                return Ok(Flow::Exit(code));
            }
            Ok(Flow::Next)
        }
        Stmt::For { var, words, body } => {
            let expanded: Vec<String> = match words {
                Some(raw_words) => {
                    let mut acc = Vec::new();
                    for rw in raw_words {
                        acc.extend(lend_stdin(stdin.as_deref_mut(), sink, |sink| {
                            expand_list_word(rw, frame, sink)
                        })?);
                    }
                    acc
                }
                None => frame.positional.clone(),
            };
            if expanded.is_empty() {
                frame.last_status = 0;
            }
            for (iter, val) in expanded.into_iter().enumerate() {
                if iter >= MAX_LOOP_ITERS {
                    return Err("for loop exceeded maximum iteration limit".to_string());
                }
                if frame.is_aborted() {
                    frame.last_status = 124;
                    return Ok(Flow::Exit(124));
                }
                frame.set_var(var, val);
                frame.loop_depth += 1;
                let flow = eval_stmt_list(body, frame, stdin.as_deref_mut(), sink);
                frame.loop_depth -= 1;
                match flow? {
                    Flow::Next => {}
                    Flow::Break(n) => {
                        if n <= 1 {
                            break;
                        }
                        return Ok(Flow::Break(n - 1));
                    }
                    Flow::Continue(n) => {
                        if n <= 1 {
                            continue;
                        }
                        return Ok(Flow::Continue(n - 1));
                    }
                    other => return Ok(other),
                }
            }
            Ok(Flow::Next)
        }
        Stmt::If {
            branches,
            else_body,
        } => {
            for (cond, body) in branches {
                frame.state.errexit_ignored += 1;
                let cf = eval_stmt_list(cond, frame, stdin.as_deref_mut(), sink);
                frame.state.errexit_ignored -= 1;
                let cf = cf?;
                if !matches!(cf, Flow::Next) {
                    return Ok(cf);
                }
                if frame.last_status == 0 {
                    return eval_stmt_list(body, frame, stdin, sink);
                }
            }
            if let Some(eb) = else_body {
                eval_stmt_list(eb, frame, stdin, sink)
            } else {
                frame.last_status = 0;
                Ok(Flow::Next)
            }
        }
        Stmt::While { until, cond, body } => {
            let mut last_body_status = 0;
            for iter in 0..MAX_LOOP_ITERS {
                if iter == MAX_LOOP_ITERS - 1 {
                    return Err("while/until loop exceeded maximum iteration limit".to_string());
                }
                if frame.is_aborted() {
                    frame.last_status = 124;
                    return Ok(Flow::Exit(124));
                }
                frame.loop_depth += 1;
                frame.state.errexit_ignored += 1;
                let mut flow = eval_stmt_list(cond, frame, stdin.as_deref_mut(), sink);
                frame.state.errexit_ignored -= 1;
                let is_done = matches!(flow, Ok(Flow::Next)) && (frame.last_status == 0) == *until;
                if matches!(flow, Ok(Flow::Next)) && !is_done {
                    flow = eval_stmt_list(body, frame, stdin.as_deref_mut(), sink);
                }
                frame.loop_depth -= 1;
                if is_done {
                    frame.last_status = last_body_status;
                    return Ok(Flow::Next);
                }
                match flow? {
                    Flow::Next => {
                        last_body_status = frame.last_status;
                    }
                    Flow::Break(n) => {
                        if n <= 1 {
                            return Ok(Flow::Next);
                        }
                        return Ok(Flow::Break(n - 1));
                    }
                    Flow::Continue(n) => {
                        last_body_status = frame.last_status;
                        if n <= 1 {
                            continue;
                        }
                        return Ok(Flow::Continue(n - 1));
                    }
                    other => return Ok(other),
                }
            }
            frame.last_status = last_body_status;
            Ok(Flow::Next)
        }
        Stmt::Case { word, arms } => {
            let subj = lend_stdin(stdin.as_deref_mut(), sink, |sink| {
                expand_word_scalar(word, frame, sink)
            })?;
            for (pats, body) in arms {
                let mut matched = false;
                for pat_raw in pats {
                    let pat = expand_word_to_quoted_pattern(pat_raw, frame, sink)?;
                    let atoms = compile_pattern_atoms(&pat);
                    if glob_atoms_match(&atoms, &subj) {
                        matched = true;
                        break;
                    }
                }
                if matched {
                    return eval_stmt_list(body, frame, stdin, sink);
                }
            }
            frame.last_status = 0;
            Ok(Flow::Next)
        }
        Stmt::Redirected { stmt, redirects } => {
            // A redirect that fails counts, whatever it belongs to.
            frame.state.failure_exempt = false;
            eval_with_redirects(redirects, frame, stdin, sink, |f, eff_in, eff_sink| {
                let flow = eval_stmt(stmt, f, eff_in, eff_sink);
                settle_exemption(stmt, f);
                flow
            })
        }
        Stmt::FuncDef { name, body } => {
            frame.functions.insert(name.clone(), body.clone());
            frame.last_status = 0;
            Ok(Flow::Next)
        }
        Stmt::ArrayAssign {
            name,
            elements,
            append,
        } => {
            let is_assoc = frame.state.assoc.contains_key(name);
            let mut pairs: Vec<(Option<String>, String)> = Vec::new();
            for el in elements {
                let keyed = el.starts_with('[').then(|| subscript_end(el, 1)).flatten();
                if let Some(end) = keyed.filter(|&end| el[end..].starts_with('=')) {
                    let val = lend_stdin(stdin.as_deref_mut(), sink, |sink| {
                        expand_assign_value(&el[end + 1..], frame, sink)
                    })?;
                    pairs.push((Some(el[1..end - 1].to_string()), val));
                    continue;
                }
                let vals = lend_stdin(stdin.as_deref_mut(), sink, |sink| {
                    expand_list_word(el, frame, sink)
                })?;
                pairs.extend(vals.into_iter().map(|v| (None, v)));
            }
            if is_assoc && pairs.first().is_some_and(|(key, _)| key.is_none()) {
                // `m=(k1 v1 k2 v2)`
                let words: Vec<String> = pairs.into_iter().map(|(_, word)| word).collect();
                pairs = words
                    .chunks(2)
                    .map(|kv| {
                        let key = shell_single_quote(&kv[0]);
                        (Some(key), kv.get(1).cloned().unwrap_or_default())
                    })
                    .collect();
            }
            if is_assoc {
                if !append {
                    frame.state.assoc.insert(name.clone(), Vec::new());
                }
            } else if !append {
                frame.set_array(name, Vec::new());
            }
            let old = frame.array_elements(name);
            let mut next = old
                .last()
                .map_or(0, |(k, _)| k.parse::<usize>().unwrap_or(0) + 1);
            for (key, val) in pairs {
                match key {
                    Some(key) => {
                        set_element(name, &key, val, false, frame, sink)?;
                        let last = array_key(name, &key, frame, sink)?;
                        next = last.parse::<usize>().map_or(next, |k| k + 1);
                    }
                    None if is_assoc => {
                        sink.push_stderr(
                            format!("{name}: {val}: must use subscript when assigning associative array\n")
                                .as_bytes(),
                        );
                        frame.last_status = 1;
                        return Ok(Flow::Next);
                    }
                    None => {
                        frame.set_array_elem(name, next, val);
                        next += 1;
                    }
                }
            }
            frame.last_status = 0;
            Ok(Flow::Next)
        }
        Stmt::Cond(expr) => {
            match lend_stdin(stdin, sink, |sink| eval_cond(expr, frame, sink)) {
                Ok(hit) => frame.last_status = i32::from(!hit),
                Err(e) if e.starts_with(FATAL_EXPANSION_PREFIX) => return Err(e),
                Err(e) => {
                    let msg = e.strip_prefix(RUNTIME_ARITH_ERR_PREFIX).unwrap_or(&e);
                    let blocked = msg.starts_with("[blocked by --root");
                    let prefix = if blocked { "" } else { "[[: " };
                    sink.push_stderr(format!("{prefix}{msg}\n").as_bytes());
                    frame.last_status = if blocked { 1 } else { 2 };
                }
            }
            Ok(Flow::Next)
        }
        Stmt::Arith(expr) => {
            eval_arith_command(expr, frame, sink)?;
            Ok(Flow::Next)
        }
        Stmt::ForArith {
            init,
            cond,
            step,
            body,
        } => {
            let before = frame.last_status;
            if !init.is_empty() && eval_arith_command(init, frame, sink)?.is_none() {
                return Ok(Flow::Next);
            }
            let mut status = 0;
            for iter in 0.. {
                if iter >= MAX_LOOP_ITERS {
                    return Err("for loop exceeded maximum iteration limit".to_string());
                }
                if !cond.is_empty() {
                    match eval_arith_command(cond, frame, sink)? {
                        Some(0) => break,
                        None => return Ok(Flow::Next),
                        Some(_) => {}
                    }
                }
                frame.last_status = if iter == 0 { before } else { status };
                frame.loop_depth += 1;
                let flow = eval_stmt_list(body, frame, stdin.as_deref_mut(), sink);
                frame.loop_depth -= 1;
                match flow? {
                    Flow::Next | Flow::Continue(0 | 1) => status = frame.last_status,
                    Flow::Break(0 | 1) => {
                        status = 0;
                        break;
                    }
                    Flow::Break(n) => return Ok(Flow::Break(n - 1)),
                    Flow::Continue(n) => return Ok(Flow::Continue(n - 1)),
                    other => return Ok(other),
                }
                if !step.is_empty() && eval_arith_command(step, frame, sink)?.is_none() {
                    return Ok(Flow::Next);
                }
            }
            frame.last_status = status;
            Ok(Flow::Next)
        }
        Stmt::Simple(cmd) => {
            let flow = eval_simple(cmd, frame, stdin, sink);
            frame.state.pipe_status.clear();
            frame.state.pipe_status.push(frame.last_status);
            flow
        }
    }
}

/// Evaluates `((expr))`: status 0 for a non-zero value. `None` after a reported error.
fn eval_arith_command(
    expr: &str,
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<Option<i64>, String> {
    match eval_arith(expr, frame, sink) {
        Ok(v) => {
            frame.last_status = i32::from(v == 0);
            Ok(Some(v))
        }
        Err(e) => match e.strip_prefix(RUNTIME_ARITH_ERR_PREFIX) {
            Some(msg) => {
                sink.push_stderr(format!("arithmetic error: {msg}\n").as_bytes());
                frame.last_status = 1;
                Ok(None)
            }
            None => Err(e),
        },
    }
}

#[derive(Clone)]
enum FdDest {
    InheritOut,
    InheritErr,
    DevNull,
    File {
        file: Arc<Mutex<std::fs::File>>,
        file_id: Option<(u32, u64)>,
        append: bool,
        write_err: Arc<FdWriteErr>,
    },
}

enum DeferredStdin {
    Bytes(Vec<u8>),
    File(std::fs::File),
}

fn make_file_write_cb(file: &Arc<Mutex<std::fs::File>>, write_err: &Arc<FdWriteErr>) -> LeafChunkCb {
    let f_c = file.clone();
    let err_c = write_err.clone();
    Arc::new(move |chunk: &[u8]| {
        if chunk.is_empty() || err_c.has_cmd_err() {
            return;
        }
        if let Ok(mut fh) = f_c.lock() {
            if let Err(e) = fh.write_all(chunk) {
                err_c.record(format!("redirect write error: {e}\n"));
            }
        }
    })
}

fn emit_redir_err(fd2: &FdDest, parent_sink: &mut OutputBuf, msg: &str) {
    match fd2 {
        FdDest::DevNull => {}
        FdDest::File { file, write_err, .. } => {
            if let Ok(mut fh) = file.lock() {
                if let Err(e) = fh.write_all(msg.as_bytes()) {
                    write_err.record(format!("redirect write error: {e}\n"));
                }
            }
        }
        FdDest::InheritOut => parent_sink.push_stdout(msg.as_bytes()),
        FdDest::InheritErr => parent_sink.push_stderr(msg.as_bytes()),
    }
}

fn with_fd2_sink<T, F>(fd2: &FdDest, parent_sink: &mut OutputBuf, f: F) -> T
where
    F: FnOnce(&mut OutputBuf) -> T,
{
    match fd2 {
        FdDest::InheritErr => f(parent_sink),
        FdDest::InheritOut => {
            let ch = parent_sink.fork_stdout_channel();
            if ch.cb.is_some() {
                let mut tmp =
                    OutputBuf::new(parent_sink.max_bytes, None, ch.cb).sharing_drops(parent_sink);
                tmp.stderr_file = ch.file;
                tmp.stderr_append_file_id = ch.append_file_id;
                tmp.stderr_write_err = ch.write_err;
                f(&mut tmp)
            } else {
                let mut tmp =
                    OutputBuf::new(parent_sink.max_bytes, None, None).sharing_drops(parent_sink);
                tmp.stderr_file = ch.file;
                tmp.stderr_append_file_id = ch.append_file_id;
                tmp.stderr_write_err = ch.write_err;
                let res = f(&mut tmp);
                if !tmp.stderr.is_empty() {
                    parent_sink.push_stdout(&tmp.stderr);
                }
                res
            }
        }
        FdDest::DevNull => {
            let mut tmp =
                OutputBuf::new(parent_sink.max_bytes, None, Some(Arc::new(|_: &[u8]| {})));
            f(&mut tmp)
        }
        FdDest::File {
            file,
            file_id,
            append,
            write_err,
        } => {
            let forked = write_err.fork_writer();
            let cb = make_file_write_cb(file, &forked);
            let mut tmp = OutputBuf::new(parent_sink.max_bytes, None, Some(cb));
            tmp.stderr_file = Some(file.clone());
            tmp.stderr_append_file_id = if *append { *file_id } else { None };
            tmp.stderr_write_err = Some(forked);
            f(&mut tmp)
        }
    }
}

fn open_redir_write_file(
    target: &str,
    append: bool,
    cwd: &Path,
    ctx: &ExecCtx,
    (fd1, fd2): (&FdDest, &FdDest),
    write_paths: &mut Vec<PathBuf>,
    opened_write_errs: &mut Vec<Arc<FdWriteErr>>,
) -> Result<FdDest, String> {
    // Same validation point as redirects outside scripts: Win32 aliases, alternate data
    // streams, reserved device names, directories and read-only `@N` handles are refused.
    let resolved = match resolve_safe_write_target(
        target,
        cwd,
        ctx.root.as_deref(),
        DirTargetPolicy::Error,
        NullDevicePolicy::AllowSink,
    ) {
        Ok(ResolvedWriteTarget::NullSink) => return Ok(FdDest::DevNull),
        Ok(ResolvedWriteTarget::Stdout) => return Ok(fd1.clone()),
        Ok(ResolvedWriteTarget::Stderr) => return Ok(fd2.clone()),
        Ok(ResolvedWriteTarget::File(p)) => p,
        Err(e) if e.starts_with("[blocked") => return Err(e),
        Err(e) => return Err(format!("redirect: {e}")),
    };
    workspace_cache::global().invalidate_file_mutation(&resolved, true);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(!append)
        .append(append)
        .open(&resolved)
        .map_err(|e| format!("redirect '{target}': {e}"))?;
    let file_id = file_identity(&file);
    let write_err = FdWriteErr::new();
    opened_write_errs.push(write_err.clone());
    write_paths.push(resolved);
    Ok(FdDest::File {
        file: Arc::new(Mutex::new(file)),
        file_id,
        append,
        write_err,
    })
}

/// Applies POSIX redirections strictly left-to-right for both compound statements and simple
/// commands (including functions, built-ins, streaming externals, and `diff <(...)`).
fn eval_with_redirects<F>(
    redirects: &[PlanRedir],
    frame: &mut PlanFrame,
    mut stdin: Option<&mut StdinCursor>,
    parent_sink: &mut OutputBuf,
    body: F,
) -> Result<Flow, String>
where
    F: FnOnce(&mut PlanFrame, Option<&mut StdinCursor>, &mut OutputBuf) -> Result<Flow, String>,
{
    if frame.is_aborted() {
        frame.last_status = 130;
        return Ok(Flow::Exit(130));
    }
    if redirects.is_empty() {
        return body(frame, stdin, parent_sink);
    }

    let ctx = frame.exec_ctx();
    let mut stdin_override: Option<DeferredStdin> = None;
    let mut fd1 = FdDest::InheritOut;
    let mut fd2 = FdDest::InheritErr;
    let mut write_paths: Vec<PathBuf> = Vec::new();
    let mut opened_write_errs: Vec<Arc<FdWriteErr>> = Vec::new();
    let mut has_output_redir = false;

    for redir in redirects {
        if frame.is_aborted() {
            drop(fd1);
            drop(fd2);
            for wp in &write_paths {
                workspace_cache::global().invalidate_file_mutation(wp, true);
            }
            frame.last_status = 130;
            return Ok(Flow::Exit(130));
        }
        macro_rules! abort_redir_if_cancelled {
            () => {
                if frame.is_aborted() {
                    drop(fd1);
                    drop(fd2);
                    for wp in &write_paths {
                        workspace_cache::global().invalidate_file_mutation(wp, true);
                    }
                    frame.last_status = 130;
                    return Ok(Flow::Exit(130));
                }
            };
        }
        macro_rules! fail_redir_msg {
            ($msg:expr) => {{
                emit_redir_err(&fd2, parent_sink, &format!("{}\n", $msg));
                drop(fd1);
                drop(fd2);
                for wp in &write_paths {
                    workspace_cache::global().invalidate_file_mutation(wp, true);
                }
                frame.last_status = 1;
                return Ok(Flow::Next);
            }};
        }
        // Fatal shell expansion errors inside redirect targets (e.g. `$((1/0))`) route their
        // diagnostic through the current `fd2` AND halt script execution (matching Bash).
        macro_rules! fatal_redir_expansion_msg {
            ($msg:expr) => {{
                let raw_msg: String = $msg;
                let clean = raw_msg
                    .strip_prefix(RUNTIME_ARITH_ERR_PREFIX)
                    .or_else(|| raw_msg.strip_prefix(FATAL_EXPANSION_PREFIX))
                    .or_else(|| raw_msg.strip_prefix("shell parse error: "))
                    .unwrap_or(&raw_msg);
                emit_redir_err(&fd2, parent_sink, &format!("{clean}\n"));
                drop(fd1);
                drop(fd2);
                for wp in &write_paths {
                    workspace_cache::global().invalidate_file_mutation(wp, true);
                }
                frame.last_status = 1;
                return Ok(Flow::Exit(1));
            }};
        }
        macro_rules! expand_redir_path {
            ($word:expr, $allow_glob:expr) => {{
                // PowerShell's `> $null`, unless the script has such a variable.
                let is_ps_null =
                    $word.eq_ignore_ascii_case("$null") && frame.get_var(&$word[1..]).is_none();
                let word = match is_ps_null {
                    true => "/dev/null".to_string(),
                    false => prepare_word($word, true, frame).into_owned(),
                };
                let fields = match with_fd2_sink(&fd2, parent_sink, |s| {
                    expand_word_to_fields(&word, frame, $allow_glob, s)
                }) {
                    Ok(fs) => fs,
                    Err(msg) => fatal_redir_expansion_msg!(msg),
                };
                abort_redir_if_cancelled!();
                if fields.len() != 1 {
                    fail_redir_msg!(format!(
                        "redirect path must be 1 argument, got {}",
                        fields.len()
                    ));
                }
                fields.into_iter().next().unwrap()
            }};
        }
        match redir {
            PlanRedir::InFile(w) => {
                let target = expand_redir_path!(w, true);
                if is_null_device(&target) {
                    stdin_override = Some(DeferredStdin::Bytes(Vec::new()));
                } else {
                    match ctx.resolve_path(&frame.cwd, &target, PathAccess::Read) {
                        Ok(p) => match std::fs::File::open(&p) {
                            Ok(fh) => stdin_override = Some(DeferredStdin::File(fh)),
                            Err(e) => fail_redir_msg!(format!("redirect '{target}': {e}")),
                        },
                        Err(msg) => fail_redir_msg!(msg),
                    }
                }
            }
            PlanRedir::HereDoc(hd) => {
                let data = if hd.quoted {
                    hd.body.clone()
                } else {
                    match with_fd2_sink(&fd2, parent_sink, |s| {
                        expand_unquoted_heredoc(&hd.body, frame, s)
                    }) {
                        Ok(d) => d,
                        Err(msg) => fatal_redir_expansion_msg!(msg),
                    }
                };
                abort_redir_if_cancelled!();
                stdin_override = Some(DeferredStdin::Bytes(data.into_bytes()));
            }
            PlanRedir::HereString(w) => {
                let mut s = match with_fd2_sink(&fd2, parent_sink, |s| {
                    expand_word_scalar(w, frame, s)
                }) {
                    Ok(v) => v,
                    Err(msg) => fatal_redir_expansion_msg!(msg),
                };
                abort_redir_if_cancelled!();
                s.push('\n');
                stdin_override = Some(DeferredStdin::Bytes(s.into_bytes()));
            }
            PlanRedir::InProc(stmts) => {
                let data =
                    match with_fd2_sink(&fd2, parent_sink, |s| capture_stmts(stmts, frame, s)) {
                        Ok(d) => d,
                        Err(msg) => fatal_redir_expansion_msg!(msg),
                    };
                abort_redir_if_cancelled!();
                stdin_override = Some(DeferredStdin::Bytes(data));
            }
            PlanRedir::OutFile { target, append } => {
                has_output_redir = true;
                let expanded = expand_redir_path!(target, frame.root.is_none());
                match open_redir_write_file(
                    &expanded,
                    *append,
                    &frame.cwd,
                    &ctx,
                    (&fd1, &fd2),
                    &mut write_paths,
                    &mut opened_write_errs,
                ) {
                    Ok(dest) => fd1 = dest,
                    Err(msg) => fail_redir_msg!(msg),
                }
            }
            PlanRedir::ErrFile { target, append } => {
                has_output_redir = true;
                let expanded = expand_redir_path!(target, frame.root.is_none());
                match open_redir_write_file(
                    &expanded,
                    *append,
                    &frame.cwd,
                    &ctx,
                    (&fd1, &fd2),
                    &mut write_paths,
                    &mut opened_write_errs,
                ) {
                    Ok(dest) => fd2 = dest,
                    Err(msg) => fail_redir_msg!(msg),
                }
            }
            PlanRedir::BothFile { target, append } => {
                has_output_redir = true;
                let expanded = expand_redir_path!(target, frame.root.is_none());
                match open_redir_write_file(
                    &expanded,
                    *append,
                    &frame.cwd,
                    &ctx,
                    (&fd1, &fd2),
                    &mut write_paths,
                    &mut opened_write_errs,
                ) {
                    Ok(dest) => {
                        fd1 = dest.clone();
                        fd2 = dest;
                    }
                    Err(msg) => fail_redir_msg!(msg),
                }
            }
            PlanRedir::ErrToOut => {
                has_output_redir = true;
                fd2 = fd1.clone();
            }
            PlanRedir::OutToErr => {
                has_output_redir = true;
                fd1 = fd2.clone();
            }
            PlanRedir::OutToOut | PlanRedir::ErrToErr | PlanRedir::InToIn => {}
        }
    }

    if frame.is_aborted() {
        drop(fd1);
        drop(fd2);
        for wp in &write_paths {
            workspace_cache::global().invalidate_file_mutation(wp, true);
        }
        frame.last_status = 130;
        return Ok(Flow::Exit(130));
    }

    // Wrap the open `<file` handle lazily in `StdinCursor::File` AFTER all redirects (including
    // any `>file` truncation) have been applied, streaming arbitrarily large files to EOF with
    // zero 16 MiB cap while preserving `cat <orig >orig` -> 0 B semantics.
    let mut local_cursor = match stdin_override {
        Some(DeferredStdin::Bytes(b)) => Some(StdinCursor::new(b)),
        Some(DeferredStdin::File(fh)) => Some(StdinCursor::from_file(fh)),
        None => None,
    };
    let eff_stdin = match local_cursor.as_mut() {
        Some(lc) => Some(lc),
        None => stdin.take(),
    };

    if !has_output_redir {
        return body(frame, eff_stdin, parent_sink);
    }

    let buf_out: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let buf_err: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let max_b = parent_sink.max_bytes;
    let drops = parent_sink.drops.clone();

    let resolve_dest = |dest: &FdDest| -> ResolvedFdChannel {
        match dest {
            FdDest::DevNull => ResolvedFdChannel {
                cb: Some(Arc::new(|_: &[u8]| {})),
                file: None,
                append_file_id: None,
                write_err: None,
            },
            FdDest::File {
                file,
                file_id,
                append,
                write_err,
            } => {
                let forked = write_err.fork_writer();
                let cb = make_file_write_cb(file, &forked);
                ResolvedFdChannel {
                    cb: Some(cb),
                    file: Some(file.clone()),
                    append_file_id: if *append { *file_id } else { None },
                    write_err: Some(forked),
                }
            }
            FdDest::InheritOut => {
                let mut ch = parent_sink.fork_stdout_channel();
                if ch.cb.is_none() {
                    let b_c = buf_out.clone();
                    let drops = drops.clone();
                    ch.cb = Some(Arc::new(move |chunk: &[u8]| {
                        let mut b = b_c.lock().unwrap_or_else(|x| x.into_inner());
                        let take = chunk.len().min(max_b.saturating_sub(b.len()));
                        b.extend_from_slice(&chunk[..take]);
                        drops.add(0, (chunk.len() - take) as u64);
                    }));
                }
                ch
            }
            FdDest::InheritErr => {
                let mut ch = parent_sink.fork_stderr_channel();
                if ch.cb.is_none() {
                    let b_c = buf_err.clone();
                    let drops = drops.clone();
                    ch.cb = Some(Arc::new(move |chunk: &[u8]| {
                        let mut b = b_c.lock().unwrap_or_else(|x| x.into_inner());
                        let take = chunk.len().min(max_b.saturating_sub(b.len()));
                        b.extend_from_slice(&chunk[..take]);
                        drops.add(1, (chunk.len() - take) as u64);
                    }));
                }
                ch
            }
        }
    };

    let out_ch = resolve_dest(&fd1);
    let err_ch = resolve_dest(&fd2);
    let cb_out = out_ch.cb.unwrap();
    let cb_err = err_ch.cb.unwrap();
    let mut scoped_sink = OutputBuf::new(max_b, Some(cb_out.clone()), Some(cb_err.clone()))
        .sharing_drops(parent_sink);
    scoped_sink.stdout_file = out_ch.file;
    scoped_sink.stderr_file = err_ch.file;
    scoped_sink.stdout_append_file_id = out_ch.append_file_id;
    scoped_sink.stderr_append_file_id = err_ch.append_file_id;
    scoped_sink.stdout_write_err = out_ch.write_err;
    scoped_sink.stderr_write_err = err_ch.write_err;

    let orig_session = frame.session.take();
    if let Some(ref orig) = orig_session {
        let s_out = cb_out.clone();
        let s_err = cb_err.clone();
        frame.session = Some(SessionRuntime {
            live_sink: Arc::new(move |chunk: &[u8], is_stderr: bool| {
                if is_stderr {
                    s_err(chunk);
                } else {
                    s_out(chunk);
                }
            }),
            active_jobs: orig.active_jobs.clone(),
            shutdown_event: orig.shutdown_event.clone(),
        });
    }

    let res = body(frame, eff_stdin, &mut scoped_sink);

    // Restore session and drop all stream callbacks / file handles before flushing cache.
    frame.session = orig_session;
    drop(scoped_sink);
    drop(cb_out);
    drop(cb_err);
    drop(fd1);
    drop(fd2);

    if let Ok(b) = buf_out.lock() {
        if !b.is_empty() {
            parent_sink.push_stdout(&b);
        }
    }
    if let Ok(b) = buf_err.lock() {
        if !b.is_empty() {
            parent_sink.push_stderr(&b);
        }
    }
    for wp in &write_paths {
        workspace_cache::global().invalidate_file_mutation(wp, true);
    }
    for err_slot in &opened_write_errs {
        let _ = err_slot.take_cmd_err();
        if let Some(err_msg) = err_slot.take_scope_err() {
            parent_sink.push_stderr(err_msg.as_bytes());
            if frame.last_status == 0 {
                frame.last_status = 1;
            }
        }
    }
    res
}

fn eval_simple(
    cmd: &SimpleCmd,
    frame: &mut PlanFrame,
    mut stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<Flow, String> {
    if frame.is_aborted() {
        frame.last_status = 130;
        return Ok(Flow::Exit(130));
    }

    // POSIX simple-command order: expand command words, prefix assignments, and validate
    // `<(...)` consumer BEFORE opening output redirects (so `echo "$(cat orig)" > orig`,
    // `echo "$((1/0))" > orig`, and `cat <(echo hi) > orig` never truncate `orig` early).
    if cmd
        .items
        .iter()
        .any(|it| matches!(it, SimpleItem::ProcSub(_)))
    {
        return eval_diff_proc_sub(&cmd.items, &cmd.redirects, frame, stdin, sink);
    }

    let raw_words: Vec<&str> = cmd
        .items
        .iter()
        .filter_map(|it| match it {
            SimpleItem::Word(w) => Some(w.as_str()),
            SimpleItem::ProcSub(_) => None,
        })
        .collect();

    let mut prefix_assigns = 0usize;
    for w in &raw_words {
        if split_scalar_or_indexed_assign(w).is_some() {
            prefix_assigns += 1;
        } else {
            break;
        }
    }

    let local_assigns = &raw_words[..prefix_assigns];
    let cmd_words = &raw_words[prefix_assigns..];

    let mut last_subst_status: Option<i32> = None;
    let mut expanded_args: Vec<String> = Vec::new();
    // `export x=$y` and friends assign: the value is one word, like in `x=$y`.
    let declares = matches!(
        cmd_words.first(),
        Some(&("export" | "local" | "declare" | "typeset" | "readonly"))
    );
    let mut roles = WordRoles::default();
    let cmd_words: Vec<String> = cmd_words.iter().flat_map(|w| expand_braces(w)).collect();
    let mut verbatim: Vec<bool> = Vec::new();
    for (idx, w) in cmd_words.iter().enumerate() {
        let allow_glob = idx > 0;
        let before_subst = frame.cmd_subst_count;
        let is_path = roles.advance(w);
        let assigns = declares && idx > 0 && split_scalar_or_indexed_assign(w).is_some();
        let prepared = if assigns {
            w.as_str().into()
        } else {
            prepare_word(w, is_path, frame)
        }
        .into_owned();
        match lend_stdin(stdin.as_deref_mut(), sink, |sink| {
            if assigns {
                let (lhs, rhs) = split_scalar_or_indexed_assign(w).unwrap();
                let val = expand_assign_value(rhs, frame, sink)?;
                return Ok(vec![format!("{lhs}={val}")]);
            }
            expand_word_to_fields(&prepared, frame, allow_glob, sink)
        }) {
            Ok(mut fields) => {
                if let (0, Some(program)) = (idx, fields.first_mut()) {
                    expand_percent_names(program, frame);
                }
                verbatim.resize(verbatim.len() + fields.len(), w.starts_with('\''));
                expanded_args.extend(fields);
            }
            Err(e) => {
                if let Some(clean) = e.strip_prefix(RUNTIME_ARITH_ERR_PREFIX) {
                    sink.push_stderr(format!("arithmetic error: {clean}\n").as_bytes());
                    return Ok(frame.after_failed_arithmetic());
                }
                if e.contains("[blocked by --root") {
                    sink.push_stderr(format!("{e}\n").as_bytes());
                    frame.last_status = 1;
                    return Ok(Flow::Exit(1));
                }
                return Err(e);
            }
        }
        if frame.cmd_subst_count > before_subst {
            last_subst_status = Some(frame.last_status);
        }
    }
    if frame.is_aborted() {
        frame.last_status = 130;
        return Ok(Flow::Exit(130));
    }

    // Unified POSIX empty-command path (covers redirect-only `>"$(...)"`, pure assignments
    // `x=out y=$x >"$x"`, AND empty-expanding command words `x=out $(true) >"$x"`):
    // apply assignments left-to-right BEFORE expanding redirects, and preserve the exit status
    // of the last command substitution across both assignments and redirect expansions!
    if expanded_args.is_empty() {
        for w in local_assigns {
            let (lhs, rhs_raw) = split_scalar_or_indexed_assign(w).unwrap();
            if let Some(err_msg) = check_assign_var_policy(lhs, frame) {
                sink.push_stderr(format!("{err_msg}\n").as_bytes());
                frame.last_status = 1;
                return Ok(Flow::Exit(1));
            }
            let before_subst = frame.cmd_subst_count;
            let val = match lend_stdin(stdin.as_deref_mut(), sink, |sink| {
                expand_assign_value(rhs_raw, frame, sink)
            }) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(clean) = e.strip_prefix(RUNTIME_ARITH_ERR_PREFIX) {
                        sink.push_stderr(format!("arithmetic error: {clean}\n").as_bytes());
                        return Ok(frame.after_failed_arithmetic());
                    }
                    if e.contains("[blocked by --root") {
                        sink.push_stderr(format!("{e}\n").as_bytes());
                        frame.last_status = 1;
                        return Ok(Flow::Exit(1));
                    }
                    return Err(e);
                }
            };
            if frame.cmd_subst_count > before_subst {
                last_subst_status = Some(frame.last_status);
            }
            if frame.is_aborted() {
                frame.last_status = 130;
                return Ok(Flow::Exit(130));
            }
            if let Err(e) = assign_word(lhs, val, frame, sink) {
                if let Some(clean) = e.strip_prefix(RUNTIME_ARITH_ERR_PREFIX) {
                    let is_subscript = clean.starts_with("negative array subscript");
                    let prefix = if is_subscript {
                        ""
                    } else {
                        "arithmetic error: "
                    };
                    sink.push_stderr(format!("{prefix}{clean}\n").as_bytes());
                    return Ok(frame.after_failed_arithmetic());
                }
                return Err(e);
            }
        }
        if frame.is_aborted() {
            frame.last_status = 130;
            return Ok(Flow::Exit(130));
        }
        let base_status = last_subst_status.unwrap_or(0);
        let subst_before_redir = frame.cmd_subst_count;
        return eval_with_redirects(&cmd.redirects, frame, stdin, sink, |f, _, _| {
            if f.cmd_subst_count == subst_before_redir {
                f.last_status = base_status;
            }
            Ok(Flow::Next)
        });
    }

    // Non-empty command with prefix assignments: expand successive prefixes left-to-right in a
    // temporary command scope (`x=out y=$x cmd` gives child `x=out, y=out`) while keeping parent
    // `frame` variables intact for redirects and subsequent commands.
    let mut expanded_locals: Vec<(String, String)> = Vec::with_capacity(local_assigns.len());
    if !local_assigns.is_empty() {
        let mut temp_frame = frame.clone();
        for w in local_assigns {
            if let Some((lhs, rhs)) = split_scalar_or_indexed_assign(w) {
                if let Some(err_msg) = check_assign_var_policy(lhs, frame) {
                    sink.push_stderr(format!("{err_msg}\n").as_bytes());
                    frame.last_status = 1;
                    return Ok(Flow::Exit(1));
                }
                let v = match lend_stdin(stdin.as_deref_mut(), sink, |sink| {
                    expand_assign_value(rhs, &mut temp_frame, sink)
                }) {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(clean) = e.strip_prefix(RUNTIME_ARITH_ERR_PREFIX) {
                            sink.push_stderr(format!("arithmetic error: {clean}\n").as_bytes());
                            return Ok(frame.after_failed_arithmetic());
                        }
                        if e.contains("[blocked by --root") {
                            sink.push_stderr(format!("{e}\n").as_bytes());
                            frame.last_status = 1;
                            return Ok(Flow::Exit(1));
                        }
                        return Err(e);
                    }
                };
                if temp_frame.is_aborted() {
                    frame.last_status = 130;
                    return Ok(Flow::Exit(130));
                }
                assign_word(lhs, v, &mut temp_frame, sink)?;
                let name = lhs.trim_end_matches('+');
                let v = temp_frame.get_var(name).unwrap_or_default();
                expanded_locals.push((name.to_string(), v));
            }
        }
        frame.cmd_subst_count = temp_frame.cmd_subst_count;
        frame.last_status = temp_frame.last_status;
    }
    if frame.is_aborted() {
        frame.last_status = 130;
        return Ok(Flow::Exit(130));
    }

    eval_with_redirects(&cmd.redirects, frame, stdin, sink, |f, eff_stdin, eff_sink| {
        let flow = eval_simple_expanded(
            &expanded_args,
            &verbatim,
            &expanded_locals,
            f,
            eff_stdin,
            eff_sink,
        )?;
        if let Some((err_msg, same_as_err)) = eff_sink.take_stdout_write_err() {
            if !same_as_err {
                eff_sink.push_stderr(err_msg.as_bytes());
            }
            if f.last_status == 0 {
                f.last_status = 1;
            }
        }
        if eff_sink.take_stderr_write_err().is_some() && f.last_status == 0 {
            f.last_status = 1;
        }
        Ok(flow)
    })
}

/// The status that `return N` and `exit N` leave: one byte. The large codes of Windows programs
/// stay as they are, and a failure never turns into 0.
fn shell_status(code: i32) -> i32 {
    match code & 255 {
        byte if byte != 0 && (-255..=65535).contains(&code) => byte,
        _ => code,
    }
}

fn eval_simple_expanded(
    expanded_args: &[String],
    verbatim: &[bool],
    expanded_locals: &[(String, String)],
    frame: &mut PlanFrame,
    mut stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<Flow, String> {
    if frame.is_aborted() {
        frame.last_status = 130;
        return Ok(Flow::Exit(130));
    }

    let cmd_name = expanded_args[0].as_str();
    let rest_args = &expanded_args[1..];
    if frame.state.xtrace {
        let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=,+@%".contains(c);
        let shown: Vec<String> = expanded_args
            .iter()
            .map(|a| match !a.is_empty() && a.chars().all(plain) {
                true => a.clone(),
                false => shell_single_quote(a),
            })
            .collect();
        sink.push_stderr(format!("+ {}\n", shown.join(" ")).as_bytes());
    }

    if matches!(cmd_name, "[" | "test") && rest_args.iter().any(|a| a == "-v" || a == "-o") {
        if let Some(args) = answer_shell_tests(expanded_args, frame, sink)? {
            return eval_simple_expanded(&args, verbatim, expanded_locals, frame, stdin, sink);
        }
    }

    // Control-flow & stateful shell built-ins. A function of the same name comes first.
    let special = match frame.functions.contains_key(cmd_name) {
        true => "",
        false => cmd_name,
    };
    match special {
        "egrep" | "fgrep" => {
            let flag = if special == "egrep" { "-E" } else { "-F" };
            let mut args = vec!["grep".to_string(), flag.to_string()];
            args.extend_from_slice(rest_args);
            let mut verbatim = verbatim.to_vec();
            verbatim.insert(verbatim.len().min(1), false);
            // They are programs, so a function named `grep` does not change them.
            let hidden = frame.functions.remove("grep");
            let flow = eval_simple_expanded(&args, &verbatim, expanded_locals, frame, stdin, sink);
            frame.functions.extend(hidden.map(|body| ("grep".to_string(), body)));
            return flow;
        }
        "break" | "continue" => {
            frame.last_status = 0;
            if frame.loop_depth == 0 {
                let msg = "only meaningful in a `for', `while', or `until' loop";
                sink.push_stderr(format!("{special}: {msg}\n").as_bytes());
                return Ok(Flow::Next);
            }
            let n = rest_args.first().and_then(|s| s.parse::<usize>().ok()).unwrap_or(1);
            let n = n.clamp(1, frame.loop_depth);
            return Ok(if special == "break" { Flow::Break(n) } else { Flow::Continue(n) });
        }
        "return" if frame.call_depth == 0 => {
            sink.push_stderr(b"return: can only `return' from a function or sourced script\n");
            frame.last_status = 2;
            return Ok(Flow::Next);
        }
        "return" => {
            let code = rest_args
                .first()
                .and_then(|s| s.parse::<i32>().ok())
                .map_or(frame.last_status, shell_status);
            frame.last_status = code;
            return Ok(Flow::Return(code));
        }
        "exit" => {
            let code = rest_args
                .first()
                .and_then(|s| s.parse::<i32>().ok())
                .map_or(frame.last_status, shell_status);
            frame.last_status = code;
            return Ok(Flow::Exit(code));
        }
        ":" | "true" => {
            frame.last_status = 0;
            return Ok(Flow::Next);
        }
        "false" => {
            frame.last_status = 1;
            return Ok(Flow::Next);
        }
        "export" => {
            frame.stats.used_builtin.store(true, Ordering::Relaxed);
            for a in rest_args {
                if let Some((k, v)) = a.split_once('=') {
                    if frame.root.is_some() && k.eq_ignore_ascii_case("PWD") {
                        sink.push_stderr(
                            b"[blocked by --root: direct PWD assignment is not allowed under --root]\n",
                        );
                        frame.last_status = 1;
                        return Ok(Flow::Exit(1));
                    }
                    if let Some(base) = k.strip_suffix('+').filter(|b| is_valid_ident(b)) {
                        let old = frame.get_var(base).unwrap_or_default();
                        frame.export_var(base, Some(old + v));
                    } else if is_valid_ident(k) {
                        frame.export_var(k, Some(v.to_string()));
                    }
                } else if is_valid_ident(a) {
                    frame.export_var(a, None);
                }
            }
            frame.last_status = 0;
            return Ok(Flow::Next);
        }
        s if s.eq_ignore_ascii_case("unset") => {
            frame.stats.used_builtin.store(true, Ordering::Relaxed);
            for a in rest_args {
                if let Some((name, idx)) = parse_indexed_lhs(a) {
                    let key = array_key(name, idx, frame, sink)?;
                    if let Some(entries) = frame.state.assoc.get_mut(name) {
                        entries.retain(|(k, _)| *k != key);
                    } else if let (Some(arr), Ok(i)) =
                        (frame.arrays.get_mut(name), key.parse::<usize>())
                    {
                        arr.remove(&i);
                    }
                    continue;
                }
                if matches!(a.as_str(), "-v" | "-f" | "-n" | "--") {
                    continue;
                }
                let flag = rest_args[0].as_str();
                let is_function = flag == "-f"
                    || flag != "-v" && frame.functions.contains_key(a) && frame.get_var(a).is_none();
                if is_function {
                    frame.functions.remove(a);
                } else {
                    frame.unset_var(a);
                }
            }
            frame.last_status = 0;
            return Ok(Flow::Next);
        }
        "set" => {
            frame.last_status = run_set(rest_args, frame, sink);
            return Ok(Flow::Next);
        }
        "cd" | "pushd" | "popd" => {
            return change_directory(cmd_name, rest_args, frame, sink);
        }
        "sleep" => {
            let mut total = Duration::ZERO;
            for a in rest_args {
                match parse_sleep_duration(a) {
                    Ok(d) => total = total.saturating_add(d),
                    Err(e) => {
                        sink.push_stderr(format!("{e}\n").as_bytes());
                        frame.last_status = 1;
                        return Ok(Flow::Next);
                    }
                }
            }
            let started = Instant::now();
            while let Some(rem) = total
                .checked_sub(started.elapsed())
                .filter(|d| !d.is_zero())
            {
                if frame.is_aborted() {
                    frame.last_status = 124;
                    return Ok(Flow::Exit(124));
                }
                std::thread::sleep(rem.min(Duration::from_millis(25)));
            }
            frame.last_status = 0;
            return Ok(Flow::Next);
        }
        "read" => {
            if let Some(sc) = stdin.as_deref_mut() {
                settle_late_stdin(sc, false, frame, sink);
            }
            let ifs = expanded_locals.iter().rev().find(|(k, _)| k == "IFS");
            return run_read(rest_args, ifs.map(|(_, v)| v.as_str()), frame, stdin, sink);
        }
        "mapfile" | "readarray" => {
            if let Some(sc) = stdin.as_deref_mut() {
                settle_late_stdin(sc, false, frame, sink);
            }
            return run_mapfile(cmd_name, rest_args, frame, stdin, sink);
        }
        "shift" => {
            let n = match rest_args.first().map(|s| s.parse::<usize>()) {
                None => 1,
                Some(Ok(n)) => n,
                Some(Err(_)) => {
                    sink.push_stderr(b"shift: numeric argument required\n");
                    frame.last_status = 1;
                    return Ok(Flow::Next);
                }
            };
            let enough = n <= frame.positional.len();
            if enough {
                frame.positional.drain(..n);
            }
            frame.last_status = i32::from(!enough);
            return Ok(Flow::Next);
        }
        "local" | "declare" | "typeset" | "readonly" => {
            frame.last_status = run_declare(cmd_name, rest_args, frame, sink)?;
            return Ok(Flow::Next);
        }
        "let" => {
            for a in rest_args {
                if eval_arith_command(a, frame, sink)?.is_none() {
                    break;
                }
            }
            return Ok(Flow::Next);
        }
        "eval" | "source" | "." => {
            return run_nested_script(cmd_name, rest_args, frame, stdin, sink);
        }
        "command" | "builtin" | "type" => {
            let mut args = rest_args;
            let mut query = (cmd_name == "type").then_some('t');
            while let Some(flag) = args.first().filter(|a| a.starts_with('-') && a.len() > 1) {
                match flag.as_str() {
                    "-v" | "-V" | "-p" if cmd_name == "command" => {
                        if flag != "-p" {
                            query = Some(if flag == "-v" { 'v' } else { 't' });
                        }
                    }
                    "-t" if cmd_name == "type" => query = Some('k'),
                    "-p" | "-P" if cmd_name == "type" => query = Some('p'),
                    "-a" if cmd_name == "type" => {}
                    "--" => {}
                    _ => {
                        sink.push_stderr(
                            format!("{cmd_name}: {flag}: option not supported by fastsh\n")
                                .as_bytes(),
                        );
                        frame.last_status = 2;
                        return Ok(Flow::Next);
                    }
                }
                args = &args[1..];
            }
            if let Some(style) = query {
                frame.last_status = describe_commands(cmd_name, style, args, frame, sink);
                return Ok(Flow::Next);
            }
            if args.is_empty() {
                frame.last_status = 0;
                return Ok(Flow::Next);
            }
            if cmd_name == "builtin" && !is_shell_builtin(&args[0]) {
                sink.push_stderr(format!("builtin: {}: not a shell builtin\n", args[0]).as_bytes());
                frame.last_status = 1;
                return Ok(Flow::Next);
            }
            let hidden = frame.functions.remove(&args[0]);
            let quoted = &verbatim[verbatim.len().saturating_sub(args.len())..];
            let flow = eval_simple_expanded(args, quoted, expanded_locals, frame, stdin, sink);
            if let Some(body) = hidden {
                frame.functions.insert(args[0].clone(), body);
            }
            return flow;
        }
        "trap" => {
            frame.last_status = run_trap(rest_args, frame, sink);
            return Ok(Flow::Next);
        }
        "wait" => {
            frame.last_status = 0;
            return Ok(Flow::Next);
        }
        "shopt" => {
            let enable = rest_args.first().is_some_and(|a| a == "-s");
            let names = rest_args.iter().filter(|a| !a.starts_with('-'));
            frame.last_status = 0;
            for name in names {
                match name.as_str() {
                    "nullglob" => frame.state.nullglob = enable,
                    "expand_aliases" | "checkwinsize" | "sourcepath" | "progcomp" => {}
                    _ if !enable => {}
                    _ => {
                        sink.push_stderr(
                            format!("shopt: {name}: not supported by fastsh\n").as_bytes(),
                        );
                        frame.last_status = 1;
                    }
                }
            }
            return Ok(Flow::Next);
        }
        "exec" => {
            let skip = 1 + usize::from(rest_args.first().is_some_and(|a| a == "--"));
            let rest_args = &expanded_args[skip..];
            if rest_args.is_empty() {
                sink.push_stderr(
                    b"exec: changing the shell's own redirections is not supported by fastsh; redirect a { ...; } group instead\n",
                );
                frame.last_status = 1;
                return Ok(Flow::Exit(1));
            }
            let quoted = verbatim.get(skip..).unwrap_or(&[]);
            let flow =
                eval_simple_expanded(rest_args, quoted, expanded_locals, frame, stdin, sink)?;
            frame.finish_with(&flow);
            return Ok(Flow::Exit(frame.last_status));
        }
        // `timeout /t 5` is Windows' own program.
        "timeout" if !rest_args.first().is_some_and(|a| a.starts_with('/')) => {
            return run_timeout(rest_args, verbatim, expanded_locals, frame, stdin, sink);
        }
        "hash" | "umask" | "ulimit" | "alias" | "unalias" => {
            frame.last_status = run_shell_setting(cmd_name, rest_args, frame, sink);
            return Ok(Flow::Next);
        }
        // Only a name made at run time gets here; the rest of the script may depend on it.
        name if UNSUPPORTED_COMMANDS.contains(&name) => {
            sink.push_stderr(format!("not supported by fastsh: {name}\n").as_bytes());
            frame.last_status = 2;
            return Ok(Flow::Exit(2));
        }
        "printf" if crate::printf::variable(rest_args).is_some() => {
            let (target, printed) = crate::printf::variable(rest_args).unwrap_or_default();
            if !crate::printf::is_variable(target) {
                let said = format!("printf: `{target}': not a valid identifier\n");
                sink.push_stderr(said.as_bytes());
                frame.last_status = 2;
                return Ok(Flow::Next);
            }
            let mut capture = OutputBuf::new(sink.max_bytes, None, None);
            let args: Vec<String> = std::iter::once("printf".to_string())
                .chain(printed.iter().cloned())
                .collect();
            let flow = eval_simple_expanded(&args, &[], &[], frame, None, &mut capture)?;
            sink.push_stderr(&capture.stderr);
            // Without a format the variable keeps its value.
            if frame.last_status != 2 {
                let bytes = capture.stdout.split(|b| *b == 0).next().unwrap_or_default();
                let text = variable_text(bytes, frame);
                assign_word(target, text, frame, sink)?;
            }
            return Ok(flow);
        }
        _ => {}
    }

    // User-defined shell function invocation (works identically with or without redirects!)
    if let Some(fn_body) = frame.functions.get(cmd_name).cloned() {
        if frame.call_depth >= MAX_CALL_DEPTH {
            sink.push_stderr(
                format!(
                    "{cmd_name}: maximum function recursion depth ({MAX_CALL_DEPTH}) exceeded\n"
                )
                .as_bytes(),
            );
            frame.last_status = 1;
            return Ok(Flow::Next);
        }
        let saved_pos = std::mem::replace(&mut frame.positional, rest_args.to_vec());
        let mut hidden: Vec<(String, SavedVar)> = Vec::new();
        for (name, v) in expanded_locals {
            hidden.push((name.clone(), frame.save_var(name)));
            frame.set_var(name, v.clone());
        }
        frame.state.locals.push(hidden);
        frame.call_depth += 1;
        // `break` in a function does not reach the loop around the call.
        let loop_depth = std::mem::take(&mut frame.loop_depth);
        let hidden_trap = (!frame.state.errtrace).then(|| frame.state.err_trap.take());
        let flow = eval_stmt_list(&fn_body, frame, stdin, sink);
        if let (Some(trap), None) = (hidden_trap, &frame.state.err_trap) {
            frame.state.err_trap = trap;
        }
        frame.call_depth -= 1;
        frame.loop_depth = loop_depth;
        frame.positional = saved_pos;
        for (name, saved) in frame
            .state
            .locals
            .pop()
            .unwrap_or_default()
            .into_iter()
            .rev()
        {
            frame.restore_var(&name, saved);
        }
        let flow = flow?;
        return Ok(match flow {
            Flow::Return(c) => {
                frame.last_status = c;
                Flow::Next
            }
            other => other,
        });
    }

    // The two commands that scripts use most need no pipes, no input and no environment.
    let direct = match cmd_name {
        // `FASTSH_NO_BUILTIN=printf printf ...` asks for the real program.
        _ if !expanded_locals.is_empty() => None,
        "echo" => Some((0, format_echo_output_bytes(rest_args), String::new())),
        "printf" if lookup_env_ci(&frame.env, "FASTSH_NO_BUILTIN").is_none() => {
            let printed = run_printf_sync(rest_args);
            Some((printed.code, printed.out, printed.err))
        }
        _ => None,
    };
    if let Some((code, out, err)) = direct {
        frame.stats.used_builtin.store(true, Ordering::Relaxed);
        sink.push_stdout(&out);
        sink.push_stderr(err.as_bytes());
        frame.last_status = code;
        return Ok(Flow::Next);
    }

    let cmd_reads_stdin = cmd_actually_reads_stdin(cmd_name, rest_args);
    let local_pairs: Vec<(&str, String)> = expanded_locals
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();
    let child_env = frame.build_child_env(&local_pairs);
    frame.exec_ctx().record_fallback_from_env(&child_env);

    // Non-builtin external commands (and built-ins opted out via `FASTSH_NO_BUILTIN`) run
    // directly through our unified streaming ManagedChild runner so live session streaming,
    // live MCP cancellation, pipeline streaming, and real-time 2 MiB proc-sub abort all
    // execute cleanly without buffering to EOF!
    let is_external = !is_builtin_name(cmd_name)
        || is_builtin_opted_out_name(cmd_name, &child_env, frame.root.is_some());
    // The same goes for the real program behind a built-in when both share the script's input.
    let shares_input =
        cmd_reads_stdin && stdin.as_deref().is_some_and(|sc| !matches!(sc, StdinCursor::Late(_)));
    let stand_in = (!is_external && shares_input)
        .then(|| real_program(cmd_name, rest_args, &frame.cwd, &child_env, &frame.exec_ctx()))
        .flatten();
    if is_external || stand_in.is_some() {
        let is_stand_in = stand_in.is_some();
        let exe = match stand_in {
            Some(exe) => Ok(exe),
            None => runner_win::resolve_executable(OsStr::new(cmd_name), &frame.cwd, &child_env),
        };
        let exe = match exe {
            Ok(p) => p,
            Err(msg) => {
                sink.push_stderr(format!("{msg}\n").as_bytes());
                frame.last_status = runner_win::unresolved_status(&msg);
                return Ok(Flow::Next);
            }
        };
        if let Some(msg) = refuse_program_outside_root(cmd_name, &exe, frame.root.as_deref()) {
            sink.push_stderr(format!("{msg}\n").as_bytes());
            frame.last_status = 1;
            return Ok(Flow::Exit(1));
        }
        frame.stats.used_external.store(true, Ordering::Relaxed);
        let os_args: Vec<OsString> = rest_args
            .iter()
            .enumerate()
            .map(|(i, a)| match verbatim.get(i + 1) {
                Some(true) => OsString::from(a),
                _ if is_stand_in => OsString::from(a),
                _ => OsString::from(&*to_native_program_arg(a)),
            })
            .collect();
        let launch = runner_win::with_interpreter(cmd_name, exe, os_args, &frame.cwd, &child_env);
        let (exe, os_args) = match launch {
            Ok(launch) => launch,
            Err(msg) => {
                sink.push_stderr(format!("{msg}\n").as_bytes());
                frame.last_status = 126;
                return Ok(Flow::Next);
            }
        };
        let mut shared = stdin;
        let stdin_file = match shared
            .as_deref_mut()
            .map(StdinCursor::try_clone_file_for_child)
        {
            Some(Some(Ok(fh))) => {
                shared = None;
                Some(fh)
            }
            Some(Some(Err(e))) => {
                sink.push_stderr(format!("redirect input error: {e}\n").as_bytes());
                frame.last_status = 1;
                return Ok(Flow::Next);
            }
            _ => None,
        };
        let code = run_streaming_external(
            &exe,
            &os_args,
            &child_env,
            stdin_file,
            shared,
            frame,
            sink,
        )?;
        if !is_readonly_external(cmd_name, &os_args) {
            workspace_cache::global().invalidate_tree(frame.root.as_deref().unwrap_or(&frame.cwd));
        }
        frame.last_status = code;
        if frame.is_aborted() {
            return Ok(Flow::Exit(code));
        }
        return Ok(Flow::Next);
    }

    // An unmatched glob stays as written, and no Windows file can have `*` or `?` in its name:
    // `rm -f *.tmp` has nothing to do then.
    if cmd_name == "rm"
        && rest_args
            .iter()
            .any(|a| a.starts_with('-') && a.contains('f'))
    {
        let can_exist = |a: &&String| a.starts_with('-') || !a.contains(['*', '?']);
        if !rest_args.iter().all(|a| can_exist(&a)) {
            let args: Vec<String> = expanded_args.iter().filter(can_exist).cloned().collect();
            if args[1..].iter().all(|a| a.starts_with('-')) {
                frame.last_status = 0;
                return Ok(Flow::Next);
            }
            return eval_simple_expanded(&args, &[], expanded_locals, frame, stdin, sink);
        }
    }

    // Reject self-append feedback loops (`cat <data >>data`, `cat data >>data`, `cat <data &>>data`)
    // by OS file identity before reading or writing any bytes, matching GNU cat / Bash.
    if cmd_name.eq_ignore_ascii_case("cat") {
        if let Some(out_id) = sink.stdout_append_file_id {
            if cmd_reads_stdin && stdin.as_deref().and_then(StdinCursor::file_id) == Some(out_id) {
                sink.push_stderr(b"cat: -: input file is output file\n");
                frame.last_status = 1;
                return Ok(Flow::Next);
            }
            if let Ok(parsed) =
                PosixArgParser::parse("cat", CAT_FLAGS, rest_args, ParseOptions::default())
            {
                let ctx = frame.exec_ctx();
                for p in parsed.into_positionals() {
                    if p == "-" {
                        continue;
                    }
                    if let Ok(full) = ctx.resolve_path(&frame.cwd, &p, PathAccess::Read) {
                        if let Ok(fh) = std::fs::File::open(&full) {
                            if file_identity(&fh) == Some(out_id) {
                                sink.push_stderr(
                                    format!("cat: {p}: input file is output file\n").as_bytes(),
                                );
                                frame.last_status = 1;
                                return Ok(Flow::Next);
                            }
                        }
                    }
                }
            }
        }
    }

    // Built-in leaf execution through fastsh's in-process engine with direct OS file sharing or
    // streaming pipes (preserving unread file offsets across `{ head -n 1; cat; } <file` and
    // propagating OS read errors directly).
    let mut shared_cursor = None;
    let leaf_stdin = if cmd_reads_stdin {
        if let Some(sc) = stdin.as_deref_mut() {
            settle_late_stdin(sc, stdin_is_optional(cmd_name, rest_args), frame, sink);
        }
        if let Some(sc) = stdin.filter(|sc| !matches!(sc, StdinCursor::Late(_))) {
            if let Some(cloned_res) = sc.try_clone_file_for_child() {
                match cloned_res {
                    Ok(fh) => LeafStdin::File(fh),
                    Err(e) => {
                        sink.push_stderr(format!("redirect input error: {e}\n").as_bytes());
                        frame.last_status = 1;
                        return Ok(Flow::Next);
                    }
                }
            } else {
                let (prefix, rx) = sc.take_stream_parts();
                if rx.is_none() && prefix.is_empty() && !cmd_name.eq_ignore_ascii_case("grep") {
                    LeafStdin::None
                } else {
                    shared_cursor = Some(sc);
                    LeafStdin::Stream { prefix, rx }
                }
            }
        } else {
            LeafStdin::None
        }
    } else {
        LeafStdin::None
    };

    let mut leaf_args = std::borrow::Cow::Borrowed(expanded_args);
    // Line numbers help the reader, but `rg -o x f | sort | uniq -c` would count them as data.
    // First in line, so that a `-n` of the caller wins.
    if cmd_name == "rg" && (frame.state.output_is_data || sink.stdout_file.is_some()) {
        leaf_args.to_mut().insert(1, "--no-line-number".to_string());
    }
    // The `/` after a folder helps the reader too, but `for f in $(ls)` would take it for the name.
    if cmd_name == "ls" && (frame.state.output_is_data || sink.stdout_file.is_some()) {
        leaf_args.to_mut().insert(1, super::fs_ops::PLAIN_NAMES.to_string());
    }
    // `diff` shows the lines around a change to a reader. Scripts look for its `<` and `>`.
    if cmd_name == "diff" && (frame.state.output_is_data || sink.stdout_file.is_some()) {
        leaf_args.to_mut().insert(1, "--normal".to_string());
    }

    let (code, (out_b, dropped_out), (err_b, dropped_err), unread) = run_leaf_for_plan(
        &leaf_args,
        &frame.cwd,
        &child_env,
        leaf_stdin,
        frame.root.as_deref(),
        &frame.allowed_read_files,
        frame.deadline,
        &frame.stats,
        frame.abort_event.as_ref(),
        sink.live_stdout.clone(),
        sink.live_stderr.clone(),
    )?;
    // The next command goes on where this one stopped.
    if let (Some(cursor), Some((rest, rx))) = (shared_cursor, unread) {
        *cursor = StdinCursor::from_rest(rest, rx);
    }
    if sink.live_stdout.is_none() {
        sink.push_stdout(&out_b);
        sink.drops.add(0, dropped_out);
    }
    if sink.live_stderr.is_none() {
        sink.push_stderr(&err_b);
        sink.drops.add(1, dropped_err);
    }
    // GNU `ls` reports an operand it cannot open with status 2.
    let is_missing = |raw: &String| {
        let path = frame
            .exec_ctx()
            .resolve_path(&frame.cwd, raw, PathAccess::Read);
        path.is_ok_and(|p| !p.exists())
    };
    let ls_failed = cmd_name == "ls"
        && code == 1
        && rest_args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .any(is_missing);
    let code = if ls_failed { 2 } else { code };
    frame.last_status = code;
    if frame.is_aborted() {
        return Ok(Flow::Exit(code));
    }
    Ok(Flow::Next)
}

/// Programs whose exit code 1 means that a build, a test or a script failed. For most others,
/// such as `git grep`, `which` or `comm`, it can be a normal answer.
const FAILS_WITH_1: &[&str] = &[
    "ansible-playbook", "biome", "black", "bun", "bunx", "bundle", "cargo", "clang", "clang++", "cmake",
    "composer", "ctest", "deno", "docker", "dotnet", "eslint", "flake8", "g++", "gcc", "go", "gradle",
    "gradlew", "java", "javac", "jest", "make", "msbuild", "mvn", "mvnw", "mypy", "ninja", "node", "npm",
    "npx", "php", "pip", "playwright", "pnpm", "poetry", "prettier", "py", "pylint", "pyright", "pytest",
    "python", "python3", "rake", "rspec", "ruby", "ruff", "rustc", "swift", "terraform", "tox", "tsc",
    "tsx", "uv", "uvx", "vite", "vitest", "webpack", "yarn", "zig",
];

/// The footer note for a pipeline step that failed although the pipeline succeeded. Status 141 is
/// a reader that stopped early (`| head`). A step whose errors go to `/dev/null` is meant to be
/// quiet, and `robocopy` reports a successful copy as 1 to 7.
fn hidden_failure(stage: &Stmt, status: i32) -> Option<String> {
    let name = stage_program(stage);
    let expected = match (name.as_deref(), status) {
        (_, 0 | 141) => true,
        (Some(n), 1) => !FAILS_WITH_1.contains(&n),
        // `xargs` turns the 1 of a search without a match into 123.
        (None, 1) | (Some("xargs"), 123) | (Some("robocopy"), 2..8) => true,
        _ => false,
    };
    if expected || errors_discarded(stage) {
        return None;
    }
    let who = name.map_or_else(|| "a step".to_string(), |n| format!("`{n}`"));
    Some(format!("{who} before the pipe failed: exit {status}"))
}

/// Whether a pipeline step sends its error output to the null device.
fn errors_discarded(stage: &Stmt) -> bool {
    let Stmt::Simple(cmd) = stage else {
        return false;
    };
    cmd.redirects.iter().any(|redirect| match redirect {
        PlanRedir::ErrFile { target, .. } | PlanRedir::BothFile { target, .. } => {
            is_null_device(target)
        }
        _ => false,
    })
}

/// The program a pipeline step runs, in lower case and without its extension, when its text
/// names it.
fn stage_program(stage: &Stmt) -> Option<String> {
    match stage {
        Stmt::Redirected { stmt, .. } => stage_program(stmt),
        Stmt::Simple(cmd) => {
            let word = cmd.items.iter().find_map(|item| match item {
                SimpleItem::Word(w) if !w.contains('=') => Some(w.trim_matches(['"', '\''])),
                _ => None, // `NAME=value` before the program
            })?;
            let base = word.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
            let name = [".exe", ".cmd", ".bat"]
                .iter()
                .find_map(|ext| base.strip_suffix(ext))
                .unwrap_or(&base);
            let plain = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '[' | '+');
            (!name.is_empty() && name.chars().all(plain)).then(|| name.to_string())
        }
        _ => None,
    }
}

/// Adds what a concurrently running part of a script recorded in its own stats (it needs its
/// own abort flag) to the script's stats, so footers and metrics match a sequential run.
fn absorb_child_stats(parent: &ExecStats, child: &ExecStats) {
    for (total, part) in [
        (&parent.used_builtin, &child.used_builtin),
        (&parent.used_external, &child.used_external),
    ] {
        total.fetch_or(part.load(Ordering::Relaxed), Ordering::Relaxed);
    }
    let reaped = child.reaped_helpers.load(Ordering::Relaxed);
    parent.reaped_helpers.fetch_add(reaped, Ordering::Relaxed);
    for (total, part) in [
        (&parent.lossy_replacements, &child.lossy_replacements),
        (&parent.web_raw_bytes, &child.web_raw_bytes),
        (&parent.web_hits, &child.web_hits),
        (&parent.web_cached_hits, &child.web_cached_hits),
    ] {
        total.fetch_add(part.load(Ordering::Relaxed), Ordering::Relaxed);
    }
    let (web_tag, hint, source_ref, hidden_failure) = {
        let mut meta = child.meta.lock();
        (
            meta.web_tag.take(),
            meta.hint.take(),
            meta.source_ref.take(),
            meta.hidden_failure.take(),
        )
    };
    let mut meta = parent.meta.lock();
    meta.hidden_failure = meta.hidden_failure.take().or(hidden_failure);
    meta.web_tag = meta.web_tag.take().or(web_tag);
    meta.source_ref = meta.source_ref.take().or(source_ref);
    meta.hint = match (meta.hint.take(), hint) {
        (Some(a), Some(b)) => Some(format!("{a} · {b}")),
        (a, b) => a.or(b),
    };
}

/// Returns `false` when `stmt` is statically known not to read inherited stdin (for example,
/// `echo hello` or `cat fixture` or any command with its own `<`/`<<`/`<<<` redirect), so
/// `{ echo hello | cat; cat; } <file` leaves the outer input cursor untouched.
fn stmt_may_read_stdin(stmt: &Stmt, frame: &PlanFrame) -> bool {
    let has_input_redir = |redirs: &[PlanRedir]| {
        redirs.iter().any(|r| {
            matches!(
                r,
                PlanRedir::InFile(_)
                    | PlanRedir::HereDoc(_)
                    | PlanRedir::HereString(_)
                    | PlanRedir::InProc(_)
            )
        })
    };
    match stmt {
        Stmt::Redirected { stmt, redirects } => {
            if has_input_redir(redirects) {
                false
            } else {
                stmt_may_read_stdin(stmt, frame)
            }
        }
        Stmt::BraceGroup(items) | Stmt::Subshell(items) => {
            items.iter().any(|s| stmt_may_read_stdin(s, frame))
        }
        Stmt::AndOr { first, rest } => {
            stmt_may_read_stdin(first, frame)
                || rest.iter().any(|(_, s)| stmt_may_read_stdin(s, frame))
        }
        Stmt::Pipeline { stages, .. } => {
            stages.first().is_some_and(|s| stmt_may_read_stdin(s, frame))
        }
        Stmt::Cond(_) | Stmt::Arith(_) => false,
        Stmt::Simple(cmd) => {
            if has_input_redir(&cmd.redirects) {
                return false;
            }
            if cmd
                .items
                .iter()
                .any(|it| matches!(it, SimpleItem::ProcSub(_)))
            {
                return false;
            }
            let raw_words: Vec<&str> = cmd
                .items
                .iter()
                .filter_map(|it| match it {
                    SimpleItem::Word(w) => Some(w.as_str()),
                    SimpleItem::ProcSub(_) => None,
                })
                .collect();
            let mut prefix_assigns = 0usize;
            for w in &raw_words {
                if split_scalar_or_indexed_assign(w).is_some() {
                    prefix_assigns += 1;
                } else {
                    break;
                }
            }
            let cmd_words = &raw_words[prefix_assigns..];
            if cmd_words.is_empty() {
                return false;
            }
            // Any command word with dynamic command-name expansion cannot be statically classified.
            if cmd_words[0].contains(['$', '`', '*', '?', '[']) {
                return true;
            }
            let unquote_static = |w: &str| -> String {
                let mut out = String::with_capacity(w.len());
                let mut chars = w.chars();
                let mut in_sq = false;
                let mut in_dq = false;
                while let Some(c) = chars.next() {
                    if in_sq {
                        if c == '\'' {
                            in_sq = false;
                        } else {
                            out.push(c);
                        }
                    } else if in_dq {
                        if c == '"' {
                            in_dq = false;
                        } else if c == '\\' {
                            if let Some(n) = chars.next() {
                                if matches!(n, '"' | '\\') {
                                    out.push(n);
                                } else {
                                    out.push('\\');
                                    out.push(n);
                                }
                            }
                        } else {
                            out.push(c);
                        }
                    } else if c == '\'' {
                        in_sq = true;
                    } else if c == '"' {
                        in_dq = true;
                    } else if c == '\\' {
                        if let Some(n) = chars.next() {
                            out.push(n);
                        }
                    } else {
                        out.push(c);
                    }
                }
                out
            };
            let cmd_name = unquote_static(cmd_words[0]);
            if frame.functions.contains_key(cmd_name.as_str()) {
                return true;
            }
            let lower = cmd_name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "break"
                    | "continue"
                    | "return"
                    | "exit"
                    | ":"
                    | "true"
                    | "false"
                    | "export"
                    | "unset"
                    | "set"
                    | "cd"
                    | "pushd"
                    | "popd"
                    | "shift"
                    | "local"
                    | "declare"
                    | "typeset"
                    | "readonly"
                    | "let"
                    | "trap"
                    | "shopt"
                    | "wait"
                    | "type"
                    | "sleep"
                    | "echo"
                    | "printf"
                    | "test"
                    | "["
                    | "mkdir"
                    | "rm"
                    | "cp"
                    | "mv"
                    | "touch"
                    | "mktemp"
                    | "ls"
                    | "fd"
                    | "find"
                    | "stat"
                    | "du"
                    | "date"
                    | "whoami"
                    | "hostname"
                    | "printenv"
                    | "basename"
                    | "dirname"
                    | "realpath"
                    | "which"
                    | "slice"
                    | "outline"
                    | "pwd"
                    | "fetch"
                    | "websearch"
            ) {
                return false;
            }
            if lower == "read" || !is_builtin_name(&cmd_name) {
                return true;
            }
            if cmd_words[1..]
                .iter()
                .any(|w| w.contains(['$', '`', '*', '?', '[']))
            {
                return true;
            }
            let rest: Vec<String> = cmd_words[1..].iter().map(|w| unquote_static(w)).collect();
            cmd_actually_reads_stdin(&cmd_name, &rest)
        }
        _ => true,
    }
}

/// `rg PATTERN` searches the folder when no input is waiting, so it must not wait for any.
fn stdin_is_optional(cmd_name: &str, rest_args: &[String]) -> bool {
    cmd_name.eq_ignore_ascii_case("rg") && !rest_args.iter().any(|a| a == "-")
}

fn operands_need_stdin(files: &[String]) -> bool {
    files.is_empty() || files.iter().any(|f| f == "-")
}

/// Determines whether a built-in leaf will consume stdin using each built-in's authoritative
/// `PosixArgParser` flag table (single source of truth), so commands reading explicit named
/// files leave the pipeline stdin cursor intact for subsequent commands. Arguments that the table
/// rejects go to the external program, which must get the input.
fn cmd_actually_reads_stdin(cmd_name: &str, rest_args: &[String]) -> bool {
    let lower = cmd_name.to_ascii_lowercase();
    match lower.as_str() {
        "echo"
        | "printf"
        | "test"
        | "["
        | "true"
        | "false"
        | ":"
        | "mkdir"
        | "rm"
        | "cp"
        | "mv"
        | "mktemp"
        | "touch"
        | "ls"
        | "fd"
        | "find"
        | "stat"
        | "du"
        | "date"
        | "seq"
        | "whoami"
        | "hostname"
        | "printenv"
        | "basename"
        | "dirname"
        | "realpath"
        | "which"
        | "slice"
        | "outline"
        | "sleep"
        | "pwd"
        | "fetch"
        | "websearch" => false,
        "rg" | "grep" => {
            let specs = if lower == "rg" { RG_FLAGS } else { GREP_FLAGS };
            let Ok(parsed) = PosixArgParser::parse(&lower, specs, rest_args, ParseOptions::default())
            else {
                return true;
            };
            if parsed.has("help") || parsed.has("files") {
                return false;
            }
            let has_regexp_flag = !parsed.strs("regexp").is_empty();
            let searches_folder = lower == "grep" && parsed.has("recursive");
            let pos = parsed.into_positionals();
            let path_args = if has_regexp_flag {
                &pos[..]
            } else {
                pos.get(1..).unwrap_or(&[])
            };
            if searches_folder && path_args.is_empty() {
                return false;
            }
            operands_need_stdin(path_args)
        }
        "cat" => {
            let Ok(parsed) =
                PosixArgParser::parse("cat", CAT_FLAGS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            !parsed.has("help") && operands_need_stdin(&parsed.into_positionals())
        }
        "head" | "tail" => {
            let Ok(parsed) = PosixArgParser::parse(
                &lower,
                HEAD_TAIL_FLAGS,
                rest_args,
                ParseOptions {
                    allow_dash_number: true,
                    ..Default::default()
                },
            ) else {
                return true;
            };
            !parsed.has("help")
                && !super::fs_ops::wants_nothing(&parsed, lower == "head")
                && operands_need_stdin(&parsed.into_positionals())
        }
        "wc" => {
            let Ok(parsed) =
                PosixArgParser::parse("wc", WC_FLAGS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            !parsed.has("help") && operands_need_stdin(&parsed.into_positionals())
        }
        "sort" => {
            let Ok(parsed) =
                PosixArgParser::parse("sort", SORT_FLAGS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            !parsed.has("help") && operands_need_stdin(&parsed.into_positionals())
        }
        "uniq" => {
            let Ok(parsed) =
                PosixArgParser::parse("uniq", UNIQ_FLAGS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            if parsed.has("help") {
                return false;
            }
            let files = parsed.into_positionals();
            files.is_empty() || files[0] == "-"
        }
        "sed" => {
            let Ok(parsed) =
                PosixArgParser::parse("sed", SED_FLAGS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            if parsed.has("help") {
                return false;
            }
            let in_place = parsed.last_str("in_place").map(str::to_string);
            let has_expr = !parsed.strs("expression").is_empty();
            let mut pos = parsed.into_positionals();
            if in_place.as_deref() == Some("") && pos.first().is_some_and(|s| s.is_empty()) {
                let min_needed = if has_expr { 2 } else { 3 };
                if pos.len() >= min_needed {
                    pos.remove(0);
                }
            }
            let files = if has_expr {
                &pos[..]
            } else {
                pos.get(1..).unwrap_or(&[])
            };
            operands_need_stdin(files)
        }
        "awk" => crate::builtins_text::awk_input(rest_args).reads,
        "jq" => crate::jq::needs_stdin(rest_args),
        "cut" => {
            let Ok(parsed) =
                PosixArgParser::parse("cut", CUT_SPECS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            !parsed.has("help") && operands_need_stdin(&parsed.into_positionals())
        }
        "nl" => {
            let Ok(parsed) =
                PosixArgParser::parse("nl", NL_SPECS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            !parsed.has("help") && operands_need_stdin(&parsed.into_positionals())
        }
        "fold" => {
            let Ok(parsed) =
                PosixArgParser::parse("fold", FOLD_SPECS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            !parsed.has("help") && operands_need_stdin(&parsed.into_positionals())
        }
        "compact" => {
            let Ok(parsed) =
                PosixArgParser::parse("compact", COMPACT_SPECS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            !parsed.has("help") && operands_need_stdin(&parsed.into_positionals())
        }
        "iconv" => {
            let Ok(parsed) =
                PosixArgParser::parse("iconv", ICONV_SPECS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            !parsed.has("list") && operands_need_stdin(&parsed.into_positionals())
        }
        "md5sum" | "sha1sum" | "sha256sum" | "sha384sum" | "sha512sum" => {
            let Ok(parsed) =
                PosixArgParser::parse(&lower, HASH_FLAGS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            !parsed.has("help") && operands_need_stdin(&parsed.into_positionals())
        }
        "diff" => {
            let Ok(parsed) =
                PosixArgParser::parse("diff", DIFF_FLAGS, rest_args, ParseOptions::default())
            else {
                return true;
            };
            parsed.into_positionals().iter().any(|p| p == "-")
        }
        _ => true,
    }
}

fn eval_diff_proc_sub(
    items: &[SimpleItem],
    redirects: &[PlanRedir],
    frame: &mut PlanFrame,
    stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<Flow, String> {
    enum DiffSpecItem {
        Arg(String),
        Producer(usize),
    }

    // Skip leading `K=V` command-prefix assignments (e.g. `LANG=C diff <(...) <(...)`)
    // before identifying the consumer command word, expanding them cleanly before redirects.
    let mut cmd_idx = 0usize;
    while let Some(SimpleItem::Word(w)) = items.get(cmd_idx) {
        if let Some((_, rhs)) = split_scalar_or_indexed_assign(w) {
            let _ = expand_word_scalar(rhs, frame, sink)?;
            cmd_idx += 1;
        } else {
            break;
        }
    }

    // Expand consumer word to verify it is `diff` BEFORE opening any output redirects.
    let first_word = match items.get(cmd_idx) {
        Some(SimpleItem::Word(w)) => expand_word_scalar(w, frame, sink)?,
        _ => String::new(),
    };
    if first_word != "diff" {
        return Err(format!(
            "shell parse error: process substitution `<(...)` is only supported with `diff`, not '{first_word}'"
        ));
    }

    // Expand non-producer args and record positional virtual slots (zero sentinel strings).
    let mut specs: Vec<DiffSpecItem> = Vec::new();
    let mut producers: Vec<(usize, Vec<Stmt>)> = Vec::new();
    for item in &items[cmd_idx + 1..] {
        match item {
            SimpleItem::Word(w) => {
                for field in expand_word_to_fields(w, frame, true, sink)? {
                    specs.push(DiffSpecItem::Arg(field));
                }
            }
            SimpleItem::ProcSub(stmts) => {
                let idx = producers.len();
                specs.push(DiffSpecItem::Producer(idx));
                producers.push((idx, stmts.clone()));
            }
        }
    }

    if frame.is_aborted() {
        frame.last_status = 130;
        return Ok(Flow::Exit(130));
    }

    // Run all `<(...)` producers concurrently into strictly bounded 2 MiB streaming buffers,
    // forwarding stderr LIVE to `sink.live_stderr`, sharing ancestor abort flags directly with
    // zero polling latency, and registering child jobs in `active_jobs` for clean kill.
    let proc_stats = Arc::new(ExecStats::default());
    if frame.is_aborted() {
        proc_stats.abort_flag.store(true, Ordering::SeqCst);
    }
    let proc_abort_ev = runner_win::create_manual_reset_event().ok().map(Arc::new);
    if proc_stats.abort_flag.load(Ordering::Acquire) {
        if let Some(ref ev) = proc_abort_ev {
            runner_win::signal_event(ev);
        }
    }
    let overflow_flag = Arc::new(AtomicBool::new(false));
    let mut producer_outputs: Vec<Vec<u8>> = vec![Vec::new(); producers.len()];
    let mut overflow_err: Option<String> = None;
    let parent_live_err = sink.live_stderr.clone();
    let base_session = frame.session.clone();

    std::thread::scope(|scope| {
        // Bridge outer MCP cancel / session kill / timeout into `proc_stats` + `proc_abort_ev`.
        let done = Arc::new(AtomicBool::new(false));
        let done_c = done.clone();
        let outer_stats_c = frame.stats.clone();
        let ancestor_flags = frame.all_abort_flags();
        let ps_bridge = proc_stats.clone();
        let pev_bridge = proc_abort_ev.clone();
        let dl = frame.deadline;
        let bridge_h = scope.spawn(move || {
            while !done_c.load(Ordering::Acquire) {
                let expired = dl.is_some_and(|d| Instant::now() >= d);
                if expired {
                    outer_stats_c.timed_out.store(true, Ordering::Release);
                    outer_stats_c.abort_flag.store(true, Ordering::SeqCst);
                }
                if ancestor_flags.iter().any(|f| f.load(Ordering::Acquire)) {
                    ps_bridge.abort_flag.store(true, Ordering::SeqCst);
                    if let Some(ref ev) = pev_bridge {
                        runner_win::signal_event(ev);
                    }
                    break;
                }
                std::thread::park_timeout(Duration::from_millis(10));
            }
        });

        let mut handles = Vec::with_capacity(producers.len());
        for (idx, stmts) in producers {
            let mut sub_frame = frame.clone();
            sub_frame
                .parent_abort_flags
                .push(frame.stats.abort_flag.clone());
            sub_frame.stats = proc_stats.clone();
            sub_frame.abort_event = proc_abort_ev.clone();
            sub_frame.state.output_is_data = true;

            let worker_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
            let wb_cb = worker_buf.clone();
            let ov_cb = overflow_flag.clone();
            let ps_cb = proc_stats.clone();
            let pev_cb = proc_abort_ev.clone();
            let live_out: LeafChunkCb = Arc::new(move |chunk: &[u8]| {
                if chunk.is_empty() || ov_cb.load(Ordering::Acquire) {
                    return;
                }
                let mut b = wb_cb.lock().unwrap_or_else(|e| e.into_inner());
                if b.len().saturating_add(chunk.len()) > MAX_PROC_SUB_BYTES {
                    ov_cb.store(true, Ordering::SeqCst);
                    ps_cb.abort_flag.store(true, Ordering::SeqCst);
                    if let Some(ref ev) = pev_cb {
                        runner_win::signal_event(ev);
                    }
                    return;
                }
                b.extend_from_slice(chunk);
            });

            let worker_err = sink.fork_stderr_channel();
            let worker_live_err = worker_err.cb;
            let worker_err_file = worker_err.file;
            let worker_err_append_id = worker_err.append_file_id;
            let worker_err_write_err = worker_err.write_err;
            if let Some(ref sess) = base_session {
                let out_c = live_out.clone();
                let err_c = worker_live_err.clone();
                sub_frame.session = Some(SessionRuntime {
                    live_sink: Arc::new(move |chunk: &[u8], is_stderr: bool| {
                        if is_stderr {
                            if let Some(ref cb) = err_c {
                                cb(chunk);
                            }
                        } else {
                            out_c(chunk);
                        }
                    }),
                    active_jobs: sess.active_jobs.clone(),
                    shutdown_event: sess.shutdown_event.clone(),
                });
            } else {
                sub_frame.session = None;
            }

            let h = scope.spawn(move || -> (usize, Vec<u8>, Vec<u8>, Option<String>) {
                let mut buf = OutputBuf::new(MAX_PROC_SUB_BYTES, Some(live_out), worker_live_err);
                buf.stderr_file = worker_err_file;
                buf.stderr_append_file_id = worker_err_append_id;
                buf.stderr_write_err = worker_err_write_err;
                let worker_err = eval_stmt_list(&stmts, &mut sub_frame, None, &mut buf).err();
                drop(buf.live_stdout.take());
                let out_bytes = std::mem::take(
                    &mut *worker_buf.lock().unwrap_or_else(|e| e.into_inner()),
                );
                (idx, out_bytes, buf.stderr, worker_err)
            });
            handles.push(h);
        }

        for h in handles {
            match h.join() {
                Ok((idx, out_b, err_b, worker_err)) => {
                    if parent_live_err.is_none() && !err_b.is_empty() {
                        sink.push_stderr(&err_b);
                    }
                    if let Some(e) = worker_err {
                        if overflow_err.is_none() {
                            overflow_err = Some(format!("diff: process substitution failed: {e}\n"));
                        }
                    } else {
                        producer_outputs[idx] = out_b;
                    }
                }
                Err(_) => {
                    overflow_err = Some("diff: process substitution worker panicked\n".to_string());
                }
            }
        }
        done.store(true, Ordering::Release);
        bridge_h.thread().unpark();
        let _ = bridge_h.join();
    });
    absorb_child_stats(&frame.stats, &proc_stats);

    if frame.is_aborted() {
        frame.last_status = 130;
        return Ok(Flow::Exit(130));
    }

    if overflow_flag.load(Ordering::Acquire) {
        sink.push_stderr(
            format!(
                "diff: process substitution output exceeded {} byte limit\n",
                MAX_PROC_SUB_BYTES
            )
            .as_bytes(),
        );
        frame.last_status = 2;
        return Ok(Flow::Next);
    }

    if let Some(err_msg) = overflow_err {
        sink.push_stderr(err_msg.as_bytes());
        frame.last_status = 2;
        return Ok(Flow::Next);
    }

    let mut diff_args: Vec<DiffVirtualArg> = Vec::with_capacity(specs.len() + 1);
    for sp in specs {
        match sp {
            DiffSpecItem::Arg(s) => diff_args.push(DiffVirtualArg::Arg(s)),
            DiffSpecItem::Producer(idx) => {
                let bytes = std::mem::take(&mut producer_outputs[idx]);
                diff_args.push(DiffVirtualArg::Virtual(bytes));
            }
        }
    }

    eval_with_redirects(redirects, frame, stdin, sink, |f, _eff_in, eff_sink| {
        let ctx = f.exec_ctx();
        if f.state.output_is_data || eff_sink.stdout_file.is_some() {
            diff_args.insert(0, DiffVirtualArg::Arg("--normal".to_string()));
        }
        let (code, out_b, err_b) = run_diff_with_virtual_bytes(&diff_args, &f.cwd, &ctx);
        eff_sink.push_stdout(&out_b);
        eff_sink.push_stderr(&err_b);
        f.last_status = code;
        if let Some((err_msg, same_as_err)) = eff_sink.take_stdout_write_err() {
            if !same_as_err {
                eff_sink.push_stderr(err_msg.as_bytes());
            }
            if f.last_status == 0 {
                f.last_status = 1;
            }
        }
        if eff_sink.take_stderr_write_err().is_some() && f.last_status == 0 {
            f.last_status = 1;
        }
        Ok(Flow::Next)
    })
}

/// Writes a script's input into the pipe of a running program. Returns what it did not write
/// once the program ends; dropping `writer` tells the reader that nothing more follows.
fn feed_shared_stdin(
    mut writer: std::io::PipeWriter,
    mut rest: Vec<u8>,
    mut rx: Option<std::sync::mpsc::Receiver<Vec<u8>>>,
    done: &AtomicBool,
) -> (Vec<u8>, Option<std::sync::mpsc::Receiver<Vec<u8>>>) {
    let mut sent = 0usize;
    while !done.load(Ordering::Acquire) {
        if sent < rest.len() {
            let end = rest.len().min(sent + 64 * 1024);
            match writer.write(&rest[sent..end]) {
                Ok(n) => sent += n,
                Err(_) => break,
            }
            continue;
        }
        rest.clear();
        sent = 0;
        let Some(source) = rx.as_ref() else {
            break;
        };
        match source.recv_timeout(Duration::from_millis(2)) {
            Ok(chunk) => rest = chunk,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => rx = None,
        }
    }
    rest.drain(..sent);
    (rest, rx)
}

fn run_streaming_external(
    exe: &Path,
    args: &[OsString],
    env: &HashMap<OsString, OsString>,
    stdin_file: Option<std::fs::File>,
    shared_stdin: Option<&mut StdinCursor>,
    frame: &PlanFrame,
    sink: &mut OutputBuf,
) -> Result<i32, String> {
    if frame.is_aborted() {
        return Ok(130);
    }
    let cwd = &frame.cwd;
    // The script and the program share one input, so the program gets a real pipe whose read end
    // stays open here: whatever it leaves unread is taken back for the next command.
    let (stdin_file, shared) = match shared_stdin {
        Some(cursor) => {
            let (rest, rx) = cursor.take_stream_parts();
            let (reader, writer) =
                std::io::pipe().map_err(|e| format!("failed to create a stdin pipe: {e}"))?;
            let child_end = reader
                .try_clone()
                .map_err(|e| format!("failed to share a stdin pipe: {e}"))?;
            let child_end = std::fs::File::from(OwnedHandleStd::from(child_end));
            (Some(child_end), Some((cursor, reader, writer, rest, rx)))
        }
        None => (stdin_file, None),
    };
    let mut child = ManagedChild::spawn_with_stdin_file(exe, args, cwd, env, stdin_file)?;
    let job = child.job().clone();
    if let Some(ref sess_rt) = frame.session {
        let mut guard = sess_rt.active_jobs.lock().unwrap_or_else(|e| e.into_inner());
        guard.push(job.clone());
    }
    // Re-check abort AFTER registering in `active_jobs` (synchronized with `shutdown_session`
    // setting `abort_flag = true` before iterating `active_jobs`) so no child can ever orphan.
    if frame.is_aborted() {
        runner_win::terminate_job(&job, 1);
        if let Some(ref sess_rt) = frame.session {
            let mut guard = sess_rt.active_jobs.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|j| !Arc::ptr_eq(j, &job));
        }
        return Ok(130);
    }
    let child_done = Arc::new(AtomicBool::new(false));
    drop(child.take_stdin_write());
    let feeder = shared.map(|(cursor, reader, writer, rest, rx)| {
        let done = child_done.clone();
        let handle = std::thread::spawn(move || feed_shared_stdin(writer, rest, rx, &done));
        (cursor, reader, handle)
    });

    let has_live_out = sink.live_stdout.is_some();
    let has_live_err = sink.live_stderr.is_some();
    let mut stdout_sink = if let Some(cb) = sink.live_stdout.clone() {
        PipeSink::stream(move |chunk| cb(chunk))
    } else {
        PipeSink::capped(sink.max_bytes.saturating_sub(sink.stdout.len()))
    };
    let mut stderr_sink = if let Some(cb) = sink.live_stderr.clone() {
        PipeSink::stream(move |chunk| cb(chunk))
    } else {
        PipeSink::capped(sink.max_bytes.saturating_sub(sink.stderr.len()))
    };

    let mode = if frame.session.is_some() {
        ChildMode::Session
    } else {
        ChildMode::OneShot
    };
    let hooks = ChildHooks::default();
    let res = child.drive(
        mode,
        &mut stdout_sink,
        &mut stderr_sink,
        frame.deadline,
        (&frame.stats.abort_flag, frame.abort_event.as_deref()),
        hooks,
    );
    child_done.store(true, Ordering::Release);
    if let Some((cursor, mut reader, handle)) = feeder {
        // Emptying the pipe also releases a feeder that is blocked on a full one.
        let mut rest = Vec::new();
        let _ = reader.read_to_end(&mut rest);
        if let Ok((unsent, rx)) = handle.join() {
            rest.extend(unsent);
            *cursor = StdinCursor::from_rest(rest, rx);
        }
    }
    if let Some(ref sess_rt) = frame.session {
        let mut guard = sess_rt.active_jobs.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|j| !Arc::ptr_eq(j, &job));
    }
    if res.reaped_helpers > 0 {
        frame
            .stats
            .reaped_helpers
            .fetch_add(res.reaped_helpers, Ordering::Relaxed);
    }
    if res.timed_out && frame.deadline.is_some_and(|dl| Instant::now() >= dl) {
        frame.stats.timed_out.store(true, Ordering::Relaxed);
    }
    if !has_live_out {
        let out_b = stdout_sink.take_bytes();
        sink.push_stdout(&out_b);
        sink.drops.add(0, stdout_sink.dropped_bytes());
    }
    if !has_live_err {
        let err_b = stderr_sink.take_bytes();
        sink.push_stderr(&err_b);
        sink.drops.add(1, stderr_sink.dropped_bytes());
    }
    Ok(res.exit_code)
}

fn is_redir_token(w: &str) -> bool {
    if matches!(
        w,
        ">" | ">>"
            | "<"
            | "0<"
            | "&>"
            | "&>>"
            | "2>"
            | "2>>"
            | "1>"
            | "1>>"
            | "2>&"
            | "1>&"
            | ">&"
            | "0<&"
            | "<&"
    ) {
        return true;
    }
    if w.starts_with("<&") || w.starts_with(">&") {
        return true;
    }
    let rest = w.trim_start_matches(|c: char| c.is_ascii_digit());
    rest.len() < w.len() && (rest.starts_with('>') || rest.starts_with('<'))
}

fn split_scalar_or_indexed_assign(w: &str) -> Option<(&str, &str)> {
    let eq = w.find('=')?;
    let lhs = &w[..eq];
    let rhs = &w[eq + 1..];
    let base = lhs.strip_suffix('+').unwrap_or(lhs);
    if is_valid_ident(base) || parse_indexed_lhs(base).is_some() {
        Some((lhs, rhs))
    } else {
        None
    }
}

fn parse_indexed_lhs(lhs: &str) -> Option<(&str, &str)> {
    let br = lhs.find('[')?;
    if !lhs.ends_with(']') {
        return None;
    }
    let name = &lhs[..br];
    let idx = &lhs[br + 1..lhs.len() - 1];
    if is_valid_ident(name) && !idx.is_empty() {
        Some((name, idx))
    } else {
        None
    }
}

/// Options shared by `read`, `mapfile` and friends: single letters, some with a value.
struct LetterOpts<'a> {
    flags: Vec<char>,
    values: HashMap<char, &'a str>,
    rest: Vec<&'a str>,
}

fn parse_letter_opts<'a>(
    args: &'a [String],
    with_value: &str,
    known: &str,
) -> Result<LetterOpts<'a>, String> {
    let mut opts = LetterOpts {
        flags: Vec::new(),
        values: HashMap::new(),
        rest: Vec::new(),
    };
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if a == "--" {
            break;
        }
        if !a.starts_with('-') || a.len() == 1 {
            i -= 1;
            break;
        }
        for (pos, c) in a.char_indices().skip(1) {
            if with_value.contains(c) {
                let attached = &a[pos + c.len_utf8()..];
                let value = if !attached.is_empty() {
                    attached
                } else {
                    i += 1;
                    args.get(i - 1)
                        .map(String::as_str)
                        .ok_or_else(|| format!("-{c}: option requires an argument"))?
                };
                opts.values.insert(c, value);
                break;
            }
            if !known.contains(c) {
                return Err(format!("-{c}: option not supported by fastsh"));
            }
            opts.flags.push(c);
        }
    }
    opts.rest = args[i.min(args.len())..]
        .iter()
        .map(String::as_str)
        .collect();
    Ok(opts)
}

fn delimiter_byte(opts: &LetterOpts) -> u8 {
    match opts.values.get(&'d') {
        Some(d) => d.as_bytes().first().copied().unwrap_or(0),
        None => b'\n',
    }
}

fn run_read(
    args: &[String],
    ifs: Option<&str>,
    frame: &mut PlanFrame,
    stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<Flow, String> {
    let opts = match parse_letter_opts(args, "adpt", "rse") {
        Ok(opts) => opts,
        Err(e) => {
            sink.push_stderr(format!("read: {e}\n").as_bytes());
            frame.last_status = 2;
            return Ok(Flow::Next);
        }
    };
    if let Some(bad) = opts
        .rest
        .iter()
        .find(|v| !is_valid_ident(v) && parse_indexed_lhs(v).is_none())
    {
        sink.push_stderr(format!("read: `{bad}': not a valid identifier\n").as_bytes());
        frame.last_status = 1;
        return Ok(Flow::Next);
    }
    let raw = opts.flags.contains(&'r');
    let delim = delimiter_byte(&opts);
    let ifs = ifs.or(frame.custom_ifs()).unwrap_or(" \t\n").to_string();
    let mut line = String::new();
    // Where a backslash-escaped character starts: an escaped separator does not split.
    let mut escaped: Vec<usize> = Vec::new();
    let mut status = 1;
    if let Some(sc) = stdin {
        loop {
            let (text, hit_eof) = match sc.read_line(delim, || frame.is_aborted()) {
                ReadLineRes::Line { text, hit_eof } => (text, hit_eof),
                ReadLineRes::Eof => break,
                ReadLineRes::Aborted => {
                    frame.last_status = 124;
                    return Ok(Flow::Exit(124));
                }
                ReadLineRes::IoErr(e) => {
                    sink.push_stderr(format!("read: {e}\n").as_bytes());
                    break;
                }
            };
            if frame.is_aborted() {
                frame.last_status = 124;
                return Ok(Flow::Exit(124));
            }
            let mut rest = text.as_str();
            let mut continues = false;
            while let Some(at) = (!raw)
                .then(|| memchr::memchr(b'\\', rest.as_bytes()))
                .flatten()
            {
                line.push_str(&rest[..at]);
                rest = &rest[at + 1..];
                match rest.chars().next() {
                    Some(c) => {
                        escaped.push(line.len());
                        line.push(c);
                        rest = &rest[c.len_utf8()..];
                    }
                    None => continues = true,
                }
            }
            if line.is_empty() && rest.len() == text.len() {
                line = text;
            } else {
                line.push_str(rest);
            }
            if hit_eof || !continues {
                status = i32::from(hit_eof);
                break;
            }
        }
    }
    if let Some(name) = opts.values.get(&'a') {
        let fields = split_read_fields(&line, &escaped, &ifs, usize::MAX);
        frame.state.assoc.remove(*name);
        frame.set_array(name, fields);
    } else if opts.rest.is_empty() {
        frame.set_var("REPLY", line);
    } else {
        let mut fields = split_read_fields(&line, &escaped, &ifs, opts.rest.len()).into_iter();
        for name in &opts.rest {
            assign_word(name, fields.next().unwrap_or_default(), frame, sink)?;
        }
    }
    frame.last_status = status;
    Ok(Flow::Next)
}

/// Splits a `read` line at the separators in `ifs` into at most `max` fields; the last field
/// keeps the rest of the line without the separators' surrounding whitespace.
fn split_read_fields(line: &str, escaped: &[usize], ifs: &str, max: usize) -> Vec<String> {
    let is_escaped = |at: usize| escaped.binary_search(&at).is_ok();
    // The separator that starts at `at`, if there is one.
    let sep_at = |at: usize| {
        let c = line[at..].chars().next()?;
        (ifs.contains(c) && !is_escaped(at)).then_some(c)
    };
    let skip_spaces = |mut at: usize| {
        while let Some(c) = sep_at(at).filter(|c| is_ifs_space(*c)) {
            at += c.len_utf8();
        }
        at
    };
    let seps = ifs.as_bytes();
    let next_sep = |mut from: usize| loop {
        let rest = &line[from..];
        let found = match seps {
            [] => None,
            [a] => memchr::memchr(*a, rest.as_bytes()),
            [a, b, c] if ifs.is_ascii() => memchr::memchr3(*a, *b, *c, rest.as_bytes()),
            _ => rest.find(|c| ifs.contains(c)),
        };
        match found {
            Some(at) if is_escaped(from + at) => {
                from += at + rest[at..].chars().next().map_or(1, char::len_utf8);
            }
            other => break other.map(|at| from + at),
        }
    };
    let mut end = line.len();
    while let Some(c) = line[..end].chars().next_back().filter(|c| is_ifs_space(*c)) {
        let at = end - c.len_utf8();
        if sep_at(at).is_none() {
            break;
        }
        end = at;
    }
    let mut fields = Vec::new();
    let mut i = skip_spaces(0);
    while i < end {
        let stop = next_sep(i).filter(|at| *at < end).unwrap_or(end);
        let mut next = skip_spaces(stop);
        if let Some(c) = sep_at(next) {
            next = skip_spaces(next + c.len_utf8());
        }
        if fields.len() + 1 == max && next < end {
            fields.push(line[i..end].to_string());
            return fields;
        }
        fields.push(line[i..stop].to_string());
        i = next;
    }
    fields
}

fn run_mapfile(
    cmd_name: &str,
    args: &[String],
    frame: &mut PlanFrame,
    stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<Flow, String> {
    let parsed = parse_letter_opts(args, "dnsO", "t").and_then(|opts| {
        let number = |c: char| match opts.values.get(&c) {
            Some(v) => v
                .parse::<usize>()
                .map_err(|_| format!("{v}: invalid number")),
            None => Ok(0),
        };
        let numbers = (number('n')?, number('s')?, number('O')?);
        Ok((numbers, opts))
    });
    let ((limit, skip, origin), opts) = match parsed {
        Ok(p) => p,
        Err(e) => {
            sink.push_stderr(format!("{cmd_name}: {e}\n").as_bytes());
            frame.last_status = 2;
            return Ok(Flow::Next);
        }
    };
    let delim = delimiter_byte(&opts);
    let mut lines: Vec<String> = Vec::new();
    if let Some(sc) = stdin {
        while limit == 0 || lines.len() < limit + skip {
            match sc.read_line(delim, || frame.is_aborted()) {
                ReadLineRes::Line { mut text, hit_eof } => {
                    if !hit_eof && !opts.flags.contains(&'t') && delim != 0 {
                        text.push(delim as char);
                    }
                    lines.push(text);
                }
                ReadLineRes::Eof => break,
                ReadLineRes::Aborted => {
                    frame.last_status = 124;
                    return Ok(Flow::Exit(124));
                }
                ReadLineRes::IoErr(e) => {
                    sink.push_stderr(format!("{cmd_name}: {e}\n").as_bytes());
                    frame.last_status = 1;
                    return Ok(Flow::Next);
                }
            }
        }
    }
    let name = opts.rest.first().copied().unwrap_or("MAPFILE");
    if !opts.values.contains_key(&'O') {
        frame.state.assoc.remove(name);
        frame.set_array(name, Vec::new());
    }
    for (i, text) in lines.into_iter().skip(skip).enumerate() {
        frame.set_array_elem(name, origin + i, text);
    }
    frame.last_status = 0;
    Ok(Flow::Next)
}

fn run_set(args: &[String], frame: &mut PlanFrame, sink: &mut OutputBuf) -> i32 {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if a == "--" || !a.starts_with(['-', '+']) {
            let from = if a == "--" { i } else { i - 1 };
            frame.positional = args[from..].to_vec();
            return 0;
        }
        let on = a.starts_with('-');
        for c in a.chars().skip(1) {
            match c {
                'e' => frame.errexit = on,
                'u' => frame.state.nounset = on,
                'x' => frame.state.xtrace = on,
                'E' => frame.state.errtrace = on,
                'o' => {
                    let name = args.get(i).map_or("", String::as_str);
                    i += 1;
                    match name {
                        "pipefail" => frame.pipefail = on,
                        "errexit" => frame.errexit = on,
                        "nounset" => frame.state.nounset = on,
                        "xtrace" => frame.state.xtrace = on,
                        "errtrace" => frame.state.errtrace = on,
                        "posix" | "functrace" | "history" => {}
                        "braceexpand" if on => {}
                        _ => {
                            sink.push_stderr(
                                format!("set: {name}: not supported by fastsh\n").as_bytes(),
                            );
                            return 2;
                        }
                    }
                }
                // No effect in a non-interactive script.
                'T' | 'h' | 'm' | 'H' => {}
                'B' if on => {}
                _ => {
                    let sign = if on { '-' } else { '+' };
                    sink.push_stderr(
                        format!("set: {sign}{c}: not supported by fastsh\n").as_bytes(),
                    );
                    return 2;
                }
            }
        }
    }
    0
}

fn change_directory(
    cmd_name: &str,
    args: &[String],
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<Flow, String> {
    let shown = |p: &Path| format!("{}\n", p.display());
    let operand = args
        .iter()
        .find(|a| !matches!(a.as_str(), "--" | "-P" | "-L" | "-e"));
    let mut announce = false;
    let target = match (cmd_name, operand.map(String::as_str)) {
        ("popd", _) => match frame.state.dir_stack.pop() {
            Some(dir) => dir.to_string_lossy().into_owned(),
            None => {
                sink.push_stderr(b"popd: directory stack empty\n");
                frame.last_status = 1;
                return Ok(Flow::Next);
            }
        },
        (_, Some("-")) => match frame.get_var("OLDPWD") {
            Some(dir) => {
                announce = cmd_name == "cd";
                dir
            }
            None => {
                sink.push_stderr(b"cd: OLDPWD not set\n");
                frame.last_status = 1;
                return Ok(Flow::Next);
            }
        },
        (_, Some(dir)) => dir.to_string(),
        ("pushd", None) => {
            sink.push_stderr(b"pushd: no other directory\n");
            frame.last_status = 1;
            return Ok(Flow::Next);
        }
        (_, None) if frame.root.is_some() => ".".to_string(),
        (_, None) => frame.get_var("HOME").unwrap_or_else(|| ".".to_string()),
    };
    let ctx = frame.exec_ctx();
    match ctx.resolve_path(&frame.cwd, &target, PathAccess::Read) {
        Ok(p) if p.is_dir() => {
            let next = canonicalize_clean(&p).unwrap_or(p);
            let previous = std::mem::replace(&mut frame.cwd, next);
            if cmd_name == "pushd" {
                frame.state.dir_stack.push(previous.clone());
            }
            if announce {
                sink.push_stdout(shown(&frame.cwd).as_bytes());
            }
            if cmd_name != "cd" {
                let mut line = frame.cwd.display().to_string();
                for dir in frame.state.dir_stack.iter().rev() {
                    line.push(' ');
                    line.push_str(&dir.display().to_string());
                }
                sink.push_stdout(format!("{line}\n").as_bytes());
            }
            frame.state.old_pwd = Some(previous);
            frame.vars.remove("OLDPWD");
            frame.last_status = 0;
        }
        Ok(p) => {
            sink.push_stderr(format!("{cmd_name}: not a directory: {}\n", p.display()).as_bytes());
            frame.last_status = 1;
        }
        Err(msg) => {
            sink.push_stderr(format!("{msg}\n").as_bytes());
            frame.last_status = 1;
            if msg.contains("blocked by --root") {
                return Ok(Flow::Exit(1));
            }
        }
    }
    Ok(Flow::Next)
}

fn run_declare(
    cmd_name: &str,
    args: &[String],
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> Result<i32, String> {
    let mut flags = String::new();
    let mut names = args;
    while let Some(flag) = names.first().filter(|a| a.starts_with('-') && a.len() > 1) {
        flags.push_str(&flag[1..]);
        names = &names[1..];
    }
    if let Some(bad) = flags.chars().find(|c| !"aAixrgul".contains(*c)) {
        sink.push_stderr(
            format!("{cmd_name}: -{bad}: option not supported by fastsh\n").as_bytes(),
        );
        return Ok(2);
    }
    if cmd_name == "local" && frame.state.locals.is_empty() {
        sink.push_stderr(b"local: can only be used in a function\n");
        return Ok(1);
    }
    let is_local = !frame.state.locals.is_empty()
        && !flags.contains('g')
        && matches!(cmd_name, "local" | "declare" | "typeset");
    for arg in names {
        let (lhs, value) = match arg.split_once('=') {
            Some((lhs, v)) => (lhs, Some(v.to_string())),
            None => (arg.as_str(), None),
        };
        let name = lhs.strip_suffix('+').unwrap_or(lhs);
        if !is_valid_ident(name) {
            sink.push_stderr(format!("{cmd_name}: `{arg}': not a valid identifier\n").as_bytes());
            return Ok(1);
        }
        if let Some(msg) = check_assign_var_policy(name, frame) {
            sink.push_stderr(format!("{msg}\n").as_bytes());
            return Ok(1);
        }
        if is_local {
            let saved = frame.save_var(name);
            let scope = frame.state.locals.last_mut().unwrap();
            if !scope.iter().any(|(n, _)| n == name) {
                scope.push((name.to_string(), saved));
                frame.arrays.remove(name);
                frame.state.assoc.remove(name);
                frame.vars.remove(name);
            }
        }
        if flags.contains('A') {
            frame.state.assoc.entry(name.to_string()).or_default();
        } else if flags.contains('a') && !frame.arrays.contains_key(name) {
            frame.set_array(name, Vec::new());
        }
        if flags.contains('i') {
            frame.state.integers.insert(name.to_string());
        }
        if let Some(mut v) = value {
            if flags.contains('u') {
                v = v.to_uppercase();
            } else if flags.contains('l') {
                v = v.to_lowercase();
            }
            assign_word(lhs, v, frame, sink)?;
        }
        if flags.contains('x') {
            frame.export_var(name, None);
        }
    }
    Ok(0)
}

fn run_nested_script(
    cmd_name: &str,
    args: &[String],
    frame: &mut PlanFrame,
    stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<Flow, String> {
    let mut fail = |frame: &mut PlanFrame, msg: String| {
        sink.push_stderr(format!("{cmd_name}: {msg}\n").as_bytes());
        frame.last_status = 1;
        Ok(Flow::Next)
    };
    if frame.call_depth >= MAX_CALL_DEPTH {
        return fail(frame, format!("maximum depth ({MAX_CALL_DEPTH}) exceeded"));
    }
    let mut saved_positional = None;
    let text = if cmd_name == "eval" {
        let skip = usize::from(args.first().is_some_and(|a| a == "--"));
        args[skip..].join(" ")
    } else {
        let Some(file) = args.first() else {
            return fail(frame, "filename argument required".to_string());
        };
        let path = match frame
            .exec_ctx()
            .resolve_path(&frame.cwd, file, PathAccess::Read)
        {
            Ok(p) => p,
            Err(msg) => {
                sink.push_stderr(format!("{msg}\n").as_bytes());
                frame.last_status = 1;
                return Ok(Flow::Exit(1));
            }
        };
        if path == Path::new("NUL") {
            frame.last_status = 0;
            return Ok(Flow::Next);
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => return fail(frame, format!("{file}: No such file or directory")),
        };
        if args.len() > 1 {
            saved_positional = Some(std::mem::replace(&mut frame.positional, args[1..].to_vec()));
        }
        String::from_utf8_lossy(&bytes).replace("\r\n", "\n")
    };
    let stmts = match parse_script(&text) {
        Ok(stmts) => stmts,
        Err(e) => return fail(frame, e),
    };
    if stmts.is_empty() {
        frame.last_status = 0;
    }
    frame.call_depth += 1;
    let flow = eval_stmt_list(&stmts, frame, stdin, sink);
    frame.call_depth -= 1;
    if let Some(prev) = saved_positional {
        frame.positional = prev;
    }
    match flow? {
        Flow::Return(c) if cmd_name != "eval" => {
            frame.last_status = c;
            Ok(Flow::Next)
        }
        other => Ok(other),
    }
}

/// The arguments of `timeout [OPTION]... DURATION COMMAND...`.
struct TimeoutCall {
    limit: Duration,
    /// The exit code after the time ran out.
    code: i32,
    /// Index of the command in the arguments.
    command_at: usize,
}

impl TimeoutCall {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut i = 0usize;
        let mut signal_code = 143;
        let mut preserve = false;
        let mut killed = false;
        while let Some(arg) = args.get(i).filter(|a| a.starts_with('-') && a.len() > 1) {
            i += 1;
            let mut value = |attached: &str| -> Result<String, String> {
                if !attached.is_empty() {
                    return Ok(attached.to_string());
                }
                i += 1;
                let next = args.get(i - 1).cloned();
                next.ok_or_else(|| format!("option requires an argument -- '{arg}'"))
            };
            match arg.as_str() {
                "--" => break,
                "--preserve-status" => preserve = true,
                "--foreground" | "-v" | "--verbose" => {}
                "--kill-after" => {
                    value("")?;
                }
                "--signal" => killed = is_kill_signal(&value("")?),
                a if a.starts_with("--kill-after=") => {}
                a if a.starts_with("--signal=") => killed = is_kill_signal(&a[9..]),
                a if a.starts_with("-k") => {
                    value(&a[2..])?;
                }
                a if a.starts_with("-s") => killed = is_kill_signal(&value(&a[2..])?),
                _ => return Err(format!("unrecognized option '{arg}'")),
            }
        }
        let duration = args.get(i).ok_or("missing operand")?;
        let limit = parse_sleep_duration(duration)
            .map_err(|_| format!("invalid time interval '{duration}'"))?;
        if i + 1 >= args.len() {
            return Err("missing operand".to_string());
        }
        if killed {
            signal_code = 137;
        }
        Ok(Self {
            limit,
            code: if preserve || killed { signal_code } else { 124 },
            command_at: i + 1,
        })
    }
}

fn is_kill_signal(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    matches!(name.strip_prefix("SIG").unwrap_or(&name), "KILL" | "9")
}

/// Runs one command with a time limit of its own. What it printed until then is kept, and its
/// whole process tree ends with its job object.
fn run_timeout(
    args: &[String],
    verbatim: &[bool],
    expanded_locals: &[(String, String)],
    frame: &mut PlanFrame,
    stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<Flow, String> {
    let call = match TimeoutCall::parse(args) {
        Ok(call) => call,
        Err(e) => {
            sink.push_stderr(format!("timeout: {e}\n").as_bytes());
            frame.last_status = 125;
            return Ok(Flow::Next);
        }
    };
    let command = &args[call.command_at..];
    let quoted = verbatim.get(1 + call.command_at..).unwrap_or(&[]);
    let mut sub = frame.clone();
    sub.enter_subshell();
    // `timeout` starts programs; it does not see the script's functions.
    sub.functions.clear();
    sub.parent_abort_flags = frame.all_abort_flags();
    sub.stats = Arc::new(ExecStats::default());
    sub.abort_event = runner_win::create_manual_reset_event().ok().map(Arc::new);
    let own_deadline = (!call.limit.is_zero()).then(|| Instant::now() + call.limit);
    sub.deadline = [own_deadline, frame.deadline].into_iter().flatten().min();

    let done = AtomicBool::new(false);
    let watched = sub.clone();
    let flow = std::thread::scope(|scope| {
        // Wakes a command that is blocked in a read when the time is up or the caller cancels.
        let done = &done;
        let watcher = scope.spawn(move || {
            while !done.load(Ordering::Acquire) && !watched.is_aborted() {
                std::thread::park_timeout(Duration::from_millis(5));
            }
        });
        let flow = eval_simple_expanded(command, quoted, expanded_locals, &mut sub, stdin, sink);
        done.store(true, Ordering::Release);
        watcher.thread().unpark();
        flow
    });
    absorb_child_stats(&frame.stats, &sub.stats);
    let expired = sub.stats.timed_out.load(Ordering::Acquire);
    if frame.is_aborted() {
        frame.last_status = 124;
        return Ok(Flow::Exit(124));
    }
    sub.finish_with(&flow?);
    frame.last_status = if expired { call.code } else { sub.last_status };
    Ok(Flow::Next)
}

/// `command -v`, `command -V` and `type`. `style`: `v` name or path, `t` a sentence, `k` the
/// kind (`type -t`), `p` the path only.
fn is_shell_builtin(name: &str) -> bool {
    BASH_BUILTINS.contains(&name)
        || UNSUPPORTED_COMMANDS.contains(&name) && !matches!(name, "coproc" | "select")
}

/// Bash's built-ins, apart from those in `UNSUPPORTED_COMMANDS`.
const BASH_BUILTINS: &[&str] = &[
    "cd",
    "echo",
    "printf",
    "test",
    "[",
    "read",
    "export",
    "unset",
    "set",
    "shift",
    "local",
    "declare",
    "typeset",
    "let",
    "eval",
    "source",
    ".",
    "command",
    "builtin",
    "type",
    "trap",
    "exit",
    "return",
    "break",
    "continue",
    "mapfile",
    "readarray",
    "pwd",
    "true",
    "false",
    ":",
    "pushd",
    "popd",
    "readonly",
    "wait",
    "exec",
    "shopt",
    "hash",
    "umask",
    "ulimit",
    "alias",
    "unalias",
    "kill",
];

/// `umask` in the forms that need no symbolic arithmetic.
enum UmaskCall {
    Show,
    Symbolic,
    Reusable,
    Set(u32),
}

impl UmaskCall {
    fn parse(args: &[String]) -> Option<Self> {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match args.as_slice() {
            [] => Some(Self::Show),
            ["-S"] => Some(Self::Symbolic),
            ["-p"] => Some(Self::Reusable),
            [mask] if mask.bytes().all(|b| b.is_ascii_digit()) => u32::from_str_radix(mask, 8)
                .ok()
                .filter(|m| *m <= 0o777)
                .map(Self::Set),
            _ => None,
        }
    }
}

/// What `ulimit` prints for the limits that Windows does not have.
fn ulimit_value(args: &[String]) -> Option<&'static str> {
    let letters: String = match args {
        [] => return Some("unlimited"),
        [flags] => flags.strip_prefix('-')?.replace(['S', 'H'], ""),
        _ => return None,
    };
    matches!(letters.as_str(), "" | "d" | "f" | "t" | "v").then_some("unlimited")
}

/// `hash`, `umask`, `ulimit`, `alias` and `unalias`: settings that change nothing a script can
/// observe here except their own output.
fn run_shell_setting(
    cmd_name: &str,
    args: &[String],
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> i32 {
    let unsupported = |sink: &mut OutputBuf| {
        let call = format!("not supported by fastsh: {cmd_name} {}\n", args.join(" "));
        sink.push_stderr(call.as_bytes());
        2
    };
    let missing = |sink: &mut OutputBuf, name: &str| {
        sink.push_stderr(format!("{cmd_name}: {name}: not found\n").as_bytes());
        1
    };
    let define =
        |name: &str, value: &str| format!("alias {name}='{}'\n", value.replace('\'', "'\\''"));
    let mut status = 0;
    match cmd_name {
        "hash" => {
            if args.is_empty() {
                return unsupported(sink);
            }
            for name in args {
                if name == "-r" {
                    continue;
                }
                if name.starts_with('-') {
                    return unsupported(sink);
                }
                let known = is_shell_builtin(name)
                    || is_builtin_name(name)
                    || frame.functions.contains_key(name)
                    || name.contains('/')
                    || runner_win::resolve_executable(
                        OsStr::new(name),
                        &frame.cwd,
                        &frame.build_child_env(&[]),
                    )
                    .is_ok();
                if !known {
                    status = missing(sink, name);
                }
            }
        }
        "umask" => {
            let mask = frame.state.umask.unwrap_or(0o022);
            let text = match UmaskCall::parse(args) {
                None => return unsupported(sink),
                Some(UmaskCall::Set(mask)) => {
                    frame.state.umask = Some(mask);
                    return 0;
                }
                Some(UmaskCall::Show) => format!("{mask:04o}\n"),
                Some(UmaskCall::Reusable) => format!("umask {mask:04o}\n"),
                Some(UmaskCall::Symbolic) => {
                    let class = |shift: u32| -> String {
                        [(4, 'r'), (2, 'w'), (1, 'x')]
                            .iter()
                            .filter(|(bit, _)| (mask >> shift) & bit == 0)
                            .map(|(_, c)| *c)
                            .collect()
                    };
                    format!("u={},g={},o={}\n", class(6), class(3), class(0))
                }
            };
            sink.push_stdout(text.as_bytes());
        }
        "ulimit" => match ulimit_value(args) {
            Some(value) => sink.push_stdout(format!("{value}\n").as_bytes()),
            None => return unsupported(sink),
        },
        "alias" => {
            let names: Vec<&String> = args.iter().filter(|a| *a != "-p" && *a != "--").collect();
            if names.is_empty() {
                for (name, value) in &frame.state.aliases {
                    sink.push_stdout(define(name, value).as_bytes());
                }
            }
            for name in names {
                match (name.split_once('='), frame.state.aliases.get(name)) {
                    (Some((name, value)), _) => {
                        let (name, value) = (name.to_string(), value.to_string());
                        frame.state.aliases.insert(name, value);
                    }
                    (None, Some(value)) => sink.push_stdout(define(name, value).as_bytes()),
                    (None, None) => status = missing(sink, name),
                }
            }
        }
        _ => {
            for name in args.iter().filter(|a| *a != "--") {
                if name == "-a" {
                    frame.state.aliases.clear();
                } else if frame.state.aliases.remove(name).is_none() {
                    status = missing(sink, name);
                }
            }
        }
    }
    status
}

fn describe_commands(
    cmd_name: &str,
    style: char,
    names: &[String],
    frame: &mut PlanFrame,
    sink: &mut OutputBuf,
) -> i32 {
    let mut status = 0;
    for name in names {
        let is_keyword = matches!(
            name.as_str(),
            "if" | "then"
                | "else"
                | "elif"
                | "fi"
                | "for"
                | "while"
                | "until"
                | "do"
                | "done"
                | "case"
                | "esac"
                | "function"
                | "{"
                | "}"
                | "!"
                | "[["
                | "coproc"
                | "select"
                | "time"
        );
        let kind = if is_keyword {
            Some(("keyword", "a shell keyword".to_string()))
        } else if frame.functions.contains_key(name) {
            Some(("function", "a function".to_string()))
        } else if is_shell_builtin(name) {
            Some(("builtin", "a shell builtin".to_string()))
        } else {
            None
        };
        let file = || {
            let env = frame.build_child_env(&[]);
            let found = runner_win::resolve_executable(OsStr::new(name), &frame.cwd, &env);
            match found {
                Ok(p) => Some(p.display().to_string().replace('\\', "/")),
                Err(_) => is_builtin_name(name).then(|| name.clone()),
            }
        };
        let line = match (style, kind) {
            ('v', Some(_)) => Some(name.clone()),
            ('t', Some((_, text))) => Some(format!("{name} is {text}")),
            ('k', Some((word, _))) => Some(word.to_string()),
            ('p', Some(_)) => continue,
            ('t', None) => file().map(|p| format!("{name} is {p}")),
            ('k', None) => file().map(|_| "file".to_string()),
            (_, None) => file(),
            (_, Some(_)) => None,
        };
        match line {
            Some(line) => sink.push_stdout(format!("{line}\n").as_bytes()),
            None => {
                status = 1;
                if style == 't' {
                    sink.push_stderr(format!("{cmd_name}: {name}: not found\n").as_bytes());
                }
            }
        }
    }
    status
}

fn run_trap(args: &[String], frame: &mut PlanFrame, sink: &mut OutputBuf) -> i32 {
    let args = match args.first().map(String::as_str) {
        Some("--") => &args[1..],
        _ => args,
    };
    if args.is_empty() || args[0] == "-p" {
        for (name, cmd) in [
            ("EXIT", &frame.state.exit_trap),
            ("ERR", &frame.state.err_trap),
        ] {
            if let Some(cmd) = cmd {
                let quoted = shell_single_quote(cmd).replace("'\"'\"'", "'\\''");
                sink.push_stdout(format!("trap -- {quoted} {name}\n").as_bytes());
            }
        }
        return 0;
    }
    // A single operand that names a signal resets it, like `-`.
    let (action, signals) = match args {
        [only] => ("-", std::slice::from_ref(only)),
        [action, signals @ ..] => (action.as_str(), signals),
        [] => return 0,
    };
    let command = (action != "-" && !action.is_empty()).then(|| action.to_string());
    let mut status = 0;
    for signal in signals {
        let name = signal.to_ascii_uppercase();
        match name.strip_prefix("SIG").unwrap_or(&name) {
            "EXIT" | "0" => frame.state.exit_trap.clone_from(&command),
            "ERR" => frame.state.err_trap.clone_from(&command),
            "DEBUG" | "RETURN" => {
                sink.push_stderr(format!("trap: {signal}: not supported by fastsh\n").as_bytes());
                status = 1;
            }
            // Windows never delivers these to the script, so the handler has nothing to do.
            "INT" | "TERM" | "HUP" | "QUIT" | "PIPE" | "USR1" | "USR2" | "ALRM" | "CHLD"
            | "TSTP" | "CONT" | "WINCH" | "1" | "2" | "3" | "13" | "14" | "15" => {}
            _ => {
                sink.push_stderr(
                    format!("trap: {signal}: invalid signal specification\n").as_bytes(),
                );
                status = 1;
            }
        }
    }
    status
}

pub(super) fn shell_single_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn check_assign_var_policy(lhs: &str, frame: &PlanFrame) -> Option<String> {
    check_assign_var_policy_parts(lhs, frame.root.is_some())
}

fn check_assign_var_policy_parts(
    lhs: &str,
    has_root: bool,
) -> Option<String> {
    let lhs = lhs.strip_suffix('+').unwrap_or(lhs);
    let base = parse_indexed_lhs(lhs).map(|(n, _)| n).unwrap_or(lhs);
    if has_root && base == "PWD" {
        return Some(
            "[blocked by --root: direct PWD assignment is not allowed under --root]".to_string(),
        );
    }
    None
}

/// The words of a simple command as they are written, assignments left out.
fn command_words(stmt: &Stmt) -> Vec<&str> {
    match stmt {
        Stmt::Simple(cmd) => {
            let words = cmd.items.iter().filter_map(|item| match item {
                SimpleItem::Word(w) => Some(w.as_str()),
                _ => None,
            });
            words.collect()
        }
        _ => Vec::new(),
    }
}

/// Whether one of the commands in a loop body can end the loop, which is `depth` loops out.
fn leaves_loop(body: &[Stmt], depth: usize) -> bool {
    let leaves = |body: &[Stmt]| leaves_loop(body, depth);
    let one = |stmt: &Stmt| leaves_loop(std::slice::from_ref(stmt), depth);
    body.iter().any(|stmt| match stmt {
        Stmt::AndOr { first, rest } => one(first) || rest.iter().any(|(_, s)| one(s)),
        // More than one stage, or a subshell: they end only themselves.
        Stmt::Pipeline { stages, .. } => stages.len() == 1 && leaves(stages),
        Stmt::Subshell(_) => false,
        Stmt::Redirected { stmt, .. } => one(stmt),
        Stmt::If {
            branches,
            else_body,
        } => {
            branches.iter().any(|(cond, body)| leaves(cond) || leaves(body))
                || else_body.as_deref().is_some_and(leaves)
        }
        Stmt::While { cond, body, .. } => {
            leaves_loop(cond, depth + 1) || leaves_loop(body, depth + 1)
        }
        Stmt::For { body, .. } | Stmt::ForArith { body, .. } => leaves_loop(body, depth + 1),
        Stmt::BraceGroup(body) => leaves(body),
        Stmt::Case { arms, .. } => arms.iter().any(|(_, body)| leaves(body)),
        _ => match command_words(stmt)[..] {
            ["exit" | "return", ..] => true,
            ["break"] => depth == 0,
            // Only running it can tell what a variable holds.
            ["break", loops, ..] => unquote_static_literal(loops)
                .is_none_or(|loops| loops.parse().is_ok_and(|n: usize| n > depth)),
            _ => false,
        },
    })
}

/// Whether this pipeline stage goes on until a later one stops reading.
fn never_ends(stage: &Stmt) -> bool {
    match stage {
        Stmt::BraceGroup(body) | Stmt::Subshell(body) => body.last().is_some_and(never_ends),
        Stmt::Redirected { stmt, .. } => never_ends(stmt),
        Stmt::While { cond, body, until } => {
            let always = match (cond.as_slice(), until) {
                ([only], false) => matches!(command_words(only)[..], ["true"] | [":"]),
                ([only], true) => command_words(only) == ["false"],
                _ => false,
            };
            always && !leaves_loop(body, 0)
        }
        Stmt::ForArith { cond, body, .. } => cond.trim().is_empty() && !leaves_loop(body, 0),
        _ => match command_words(stage)[..] {
            ["yes", ..] => true,
            ["tail", ref args @ ..] => args.iter().take_while(|a| **a != "--").any(|a| {
                a.starts_with("--follow")
                    || a.starts_with('-') && !a.starts_with("--") && a.contains(['f', 'F'])
            }),
            ["cat", ref args @ ..] => args
                .iter()
                .any(|a| matches!(*a, "/dev/zero" | "/dev/urandom" | "/dev/random")),
            _ => false,
        },
    }
}

/// `head` and `tail` only shorten what the reader sees, unless the script defines its own.
fn only_shortens(stage: &Stmt, functions: &HashMap<String, Vec<Stmt>>) -> bool {
    matches!(stage, Stmt::Simple(cmd) if cmd.redirects.is_empty()
        && matches!(cmd.items.first(), Some(SimpleItem::Word(w))
            if (w == "head" || w == "tail") && !functions.contains_key(w)))
}

/// Built-ins run right on the thread of their stage. Only the part in use takes memory.
const STAGE_STACK: usize = 8 * 1024 * 1024;

/// Pipeline stages that run on the caller's runtime now, in the whole process.
static SHARED_STAGES: AtomicUsize = AtomicUsize::new(0);

/// A pipeline's claim on the threads of the shared runtime. Each stage holds a few of them until
/// its neighbours are done, so with more stages than threads all of them would wait forever.
struct SharedStages(usize);

impl SharedStages {
    /// A stage takes up to five of the 512 threads tokio starts for blocking work.
    const MAX: usize = 48;

    /// `None` when the runtime is taken: the stages then start their own.
    fn reserve(stages: usize) -> Option<Self> {
        let claim = Self(stages);
        let before = SHARED_STAGES.fetch_add(stages, Ordering::AcqRel);
        (before + stages <= Self::MAX).then_some(claim)
    }
}

impl Drop for SharedStages {
    fn drop(&mut self) {
        SHARED_STAGES.fetch_sub(self.0, Ordering::AcqRel);
    }
}

fn unquote_static_literal(w: &str) -> Option<String> {
    let mut out = String::with_capacity(w.len());
    let mut chars = w.chars();
    let mut in_sq = false;
    let mut in_dq = false;
    while let Some(c) = chars.next() {
        if in_sq {
            if c == '\'' {
                in_sq = false;
            } else {
                out.push(c);
            }
        } else if matches!(c, '$' | '`') {
            return None;
        } else if in_dq {
            if c == '"' {
                in_dq = false;
            } else if c == '\\' {
                if let Some(n) = chars.next() {
                    if matches!(n, '"' | '\\' | '$' | '`') {
                        out.push(n);
                    } else {
                        out.push('\\');
                        out.push(n);
                    }
                }
            } else {
                out.push(c);
            }
        } else if c == '\'' {
            in_sq = true;
        } else if c == '"' {
            in_dq = true;
        } else if c == '\\' {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn validate_static_cmd_substs_in_word(
    word: &str,
    sim_cwd: &Path,
    root: Option<&Path>,
) -> Result<(), String> {
    let bytes = word.as_bytes();
    let mut i = 0usize;
    let mut in_sq = false;
    while i < bytes.len() {
        if in_sq {
            if bytes[i] == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"$(") && !bytes[i..].starts_with(b"$((") {
            if let Ok((inner, end)) = scan_paren_body(word, i + 2) {
                if let Ok(sub_stmts) = parse_script(&inner) {
                    let mut sub_cwd = sim_cwd.to_path_buf();
                    validate_plan_static_stmts(&sub_stmts, &mut sub_cwd, root)?;
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    Ok(())
}

fn validate_plan_static_redirs(
    redirs: &[PlanRedir],
    sim_cwd: &Path,
    root: Option<&Path>,
) -> Result<(), String> {
    for r in redirs {
        let (word_opt, access) = match r {
            PlanRedir::InFile(w) => (Some(w.as_str()), PathAccess::Read),
            PlanRedir::OutFile { target, .. }
            | PlanRedir::ErrFile { target, .. }
            | PlanRedir::BothFile { target, .. } => (Some(target.as_str()), PathAccess::Write),
            PlanRedir::HereString(w) => {
                validate_static_cmd_substs_in_word(w, sim_cwd, root)?;
                (None, PathAccess::Read)
            }
            _ => (None, PathAccess::Read),
        };
        if let Some(w) = word_opt {
            validate_static_cmd_substs_in_word(w, sim_cwd, root)?;
            let is_write = access == PathAccess::Write;
            if let Some(lit) = unquote_static_literal(w) {
                let has_glob = lit.contains(['*', '?', '[']);
                if is_write && !has_glob {
                    check_output_redirect_target_safe(&lit)?;
                }
                if let Some(r_path) = root {
                    if !lit.is_empty()
                        && !has_glob
                        && !is_null_device(&lit)
                        && !(is_write && is_std_stream_device(&lit))
                        && super::fence::resolve_spill_operand(&lit, access).is_none()
                    {
                        let resolved = super::fence::resolve_arg_path(sim_cwd, &lit);
                        if super::fence::check_path_within_clean_root(r_path, &resolved, access)
                            .is_err()
                        {
                            return Err(format!(
                                "[blocked by --root: redirect '{lit}' escapes allowed root '{}']",
                                r_path.display()
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_plan_static_stmts(
    stmts: &[Stmt],
    sim_cwd: &mut PathBuf,
    root: Option<&Path>,
) -> Result<(), String> {
    for stmt in stmts {
        match stmt {
            Stmt::Simple(cmd) => {
                let raw_words: Vec<&str> = cmd
                    .items
                    .iter()
                    .filter_map(|it| match it {
                        SimpleItem::Word(w) => Some(w.as_str()),
                        SimpleItem::ProcSub(_) => None,
                    })
                    .collect();
                for it in &cmd.items {
                    if let SimpleItem::ProcSub(sub) = it {
                        let mut sub_cwd = sim_cwd.clone();
                        validate_plan_static_stmts(sub, &mut sub_cwd, root)?;
                    }
                }
                let mut prefix_assigns = 0usize;
                for w in &raw_words {
                    if let Some((lhs, rhs)) = split_scalar_or_indexed_assign(w) {
                        if let Some(msg) =
                            check_assign_var_policy_parts(lhs, root.is_some())
                        {
                            return Err(msg);
                        }
                        validate_static_cmd_substs_in_word(rhs, sim_cwd, root)?;
                        prefix_assigns += 1;
                    } else {
                        break;
                    }
                }
                let cmd_words = &raw_words[prefix_assigns..];
                for w in cmd_words {
                    validate_static_cmd_substs_in_word(w, sim_cwd, root)?;
                }
                // Validate a simple command's own redirects against the entry `sim_cwd` BEFORE
                // applying any `cd` directory change (`cd sub && cd .. >../out` opens `../out`
                // relative to `sub`, matching POSIX/Bash).
                validate_plan_static_redirs(&cmd.redirects, sim_cwd, root)?;
                if let Some(first_raw) = cmd_words.first() {
                    if let Some(first) = unquote_static_literal(first_raw) {
                        if first == "export" && root.is_some() {
                            for a_raw in &cmd_words[1..] {
                                if let Some(a) = unquote_static_literal(a_raw) {
                                    let k = a.split_once('=').map(|(k, _)| k).unwrap_or(&a);
                                    if k.eq_ignore_ascii_case("PWD") {
                                        return Err(
                                            "[blocked by --root: direct PWD assignment is not allowed under --root]"
                                                .to_string(),
                                        );
                                    }
                                }
                            }
                        }
                        if first == "cd" {
                            if let Some(target_raw) = cmd_words.get(1) {
                                if let Some(target) = unquote_static_literal(target_raw) {
                                    let next = super::fence::resolve_arg_path(sim_cwd, &target);
                                    if let Some(r_path) = root {
                                        if super::fence::check_path_within_clean_root(
                                            r_path,
                                            &next,
                                            PathAccess::Read,
                                        )
                                        .is_ok()
                                            && next.is_dir()
                                        {
                                            *sim_cwd = canonicalize_clean(&next).unwrap_or(next);
                                        }
                                    } else if next.is_dir() {
                                        *sim_cwd = canonicalize_clean(&next).unwrap_or(next);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Stmt::Cond(_) | Stmt::Arith(_) => {}
            Stmt::ForArith { body, .. } => {
                let mut b_cwd = sim_cwd.clone();
                validate_plan_static_stmts(body, &mut b_cwd, root)?;
            }
            Stmt::ArrayAssign { name, elements, .. } => {
                if let Some(msg) =
                    check_assign_var_policy_parts(name, root.is_some())
                {
                    return Err(msg);
                }
                for e in elements {
                    validate_static_cmd_substs_in_word(e, sim_cwd, root)?;
                }
            }
            Stmt::BraceGroup(items) => {
                validate_plan_static_stmts(items, sim_cwd, root)?;
            }
            Stmt::Subshell(items) => {
                let mut sub_cwd = sim_cwd.clone();
                validate_plan_static_stmts(items, &mut sub_cwd, root)?;
            }
            Stmt::AndOr { first, rest } => {
                let before = sim_cwd.clone();
                validate_plan_static_stmts(
                    std::slice::from_ref(first.as_ref()),
                    sim_cwd,
                    root,
                )?;
                for (op, rhs) in rest {
                    if matches!(op, AndOrOp::Or) {
                        *sim_cwd = before.clone();
                    }
                    validate_plan_static_stmts(
                        std::slice::from_ref(rhs),
                        sim_cwd,
                        root,
                    )?;
                }
            }
            Stmt::Pipeline { stages, .. } => {
                for st in stages {
                    let mut st_cwd = sim_cwd.clone();
                    validate_plan_static_stmts(
                        std::slice::from_ref(st),
                        &mut st_cwd,
                        root,
                    )?;
                }
            }
            Stmt::Redirected { stmt, redirects } => {
                validate_plan_static_redirs(redirects, sim_cwd, root)?;
                validate_plan_static_stmts(
                    std::slice::from_ref(stmt.as_ref()),
                    sim_cwd,
                    root,
                )?;
            }
            Stmt::If {
                branches,
                else_body,
            } => {
                for (cond, body) in branches {
                    let mut c_cwd = sim_cwd.clone();
                    validate_plan_static_stmts(cond, &mut c_cwd, root)?;
                    validate_plan_static_stmts(body, &mut c_cwd, root)?;
                }
                if let Some(eb) = else_body {
                    let mut e_cwd = sim_cwd.clone();
                    validate_plan_static_stmts(eb, &mut e_cwd, root)?;
                }
            }
            Stmt::For { words, body, .. } => {
                if let Some(ws) = words {
                    for w in ws {
                        validate_static_cmd_substs_in_word(w, sim_cwd, root)?;
                    }
                }
                let mut b_cwd = sim_cwd.clone();
                validate_plan_static_stmts(body, &mut b_cwd, root)?;
            }
            Stmt::While { cond, body, .. } => {
                let mut c_cwd = sim_cwd.clone();
                validate_plan_static_stmts(cond, &mut c_cwd, root)?;
                validate_plan_static_stmts(body, &mut c_cwd, root)?;
            }
            Stmt::Case { word, arms } => {
                validate_static_cmd_substs_in_word(word, sim_cwd, root)?;
                for (_, body) in arms {
                    let mut b_cwd = sim_cwd.clone();
                    validate_plan_static_stmts(body, &mut b_cwd, root)?;
                }
            }
            Stmt::FuncDef { body, .. } => {
                let mut b_cwd = sim_cwd.clone();
                validate_plan_static_stmts(body, &mut b_cwd, root)?;
            }
        }
    }
    Ok(())
}

// ============================================================================
// Public Entrypoints (for `run` / `run_batch` and `session:start`)
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_compound_plan_sync(
    cmd: &str,
    resolved_cwd: PathBuf,
    env: HashMap<OsString, OsString>,
    root: Option<PathBuf>,
    allowed_read_files: Vec<PathBuf>,
    timeout_ms: Option<u64>,
    stats: Arc<ExecStats>,
    abort_event: Option<Arc<OwnedHandle>>,
    start: Instant,
    ephemeral_direct: bool,
    stdin: Option<ShellPipeReader>,
    late_stdin: bool,
) -> Result<RunOutput, String> {
    let route = decide_route(cmd, &env, &resolved_cwd, root.as_deref(), stdin.is_some(), || git_bash(&env));
    let mut sim_cwd = resolved_cwd.clone();
    let refusal = match &route {
        Route::Native(stmts) => {
            validate_plan_static_stmts(stmts, &mut sim_cwd, root.as_deref()).map_err(|m| (1, m))
        }
        Route::GitBash(_) | Route::Windows(_) => Ok(()),
        Route::Refuse(msg) => Err((2, msg.clone())),
    };
    if let Err((exit_code, msg)) = refusal {
        let elapsed = start.elapsed();
        return Ok(RunOutput {
            stdout: String::new(),
            raw_stdout_bytes: None,
            stderr: format!("{msg}\n"),
            exit_code,
            elapsed_ms: elapsed.as_millis(),
            elapsed_us: elapsed.as_micros(),
            used_builtin: false,
            used_external: false,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: None,
            hint: None,
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        });
    }
    let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
    let mut frame = PlanFrame {
        state: ShellState::default(),
        cwd: resolved_cwd,
        env: Arc::new(env),
        vars: HashMap::new(),
        exported: HashSet::new(),
        arrays: HashMap::new(),
        functions: HashMap::new(),
        positional: Vec::new(),
        last_status: 0,
        pipefail: false,
        errexit: false,
        call_depth: 0,
        loop_depth: 0,
        cmd_subst_count: 0,
        root,
        allowed_read_files,
        stats: stats.clone(),
        parent_abort_flags: Vec::new(),
        abort_event,
        deadline,
        session: None,
    };
    frame.exec_ctx().record_fallback_from_env(&frame.env);
    let max_bytes = runner_win::MAX_PIPE_CAPTURE_BYTES;
    let (tapped, mut sink) = match stats.tap.clone() {
        Some(tap) => {
            let (tapped, sink) = TappedCapture::open(tap, max_bytes);
            (Some(tapped), sink)
        }
        None => (None, OutputBuf::new(max_bytes, None, None)),
    };
    let mut stdin_cursor = stdin.map(|reader| match late_stdin {
        true => StdinCursor::Late(reader),
        false => StdinCursor::from_shell_reader(reader),
    });
    // The page a `fetch` read is named in the footer only when its text is the whole output.
    let is_single_fetch = matches!(&route, Route::Native(stmts) if matches!(stmts.as_slice(),
        [Stmt::Simple(cmd)] if matches!(cmd.items.first(), Some(SimpleItem::Word(w)) if w == "fetch")
            && cmd.items.iter().all(|item| matches!(item, SimpleItem::Word(_)))));
    let res = run_route(route, cmd, &mut frame, stdin_cursor.as_mut(), &mut sink);
    if !is_single_fetch {
        stats.meta.lock().source_ref = None;
    }
    let tap = tapped.map(|t| t.close(&mut sink));
    let exit_code = match res {
        Ok(()) => frame.last_status,
        Err(e) => {
            if sink.stdout.is_empty() && sink.stderr.is_empty() {
                return Err(e);
            }
            if !sink.stderr.is_empty() && !sink.stderr.ends_with(b"\n") {
                sink.push_stderr(b"\n");
            }
            sink.push_stderr(format!("{e}\n").as_bytes());
            if let Some(tap) = tap {
                tap.send(Stream::Stderr, format!("{e}\n").as_bytes());
            }
            2
        }
    };
    let aborted = [&stats.timed_out, &*stats.abort_flag]
        .iter()
        .any(|f| f.load(Ordering::Acquire));
    let exit_code = if aborted { 124 } else { exit_code };
    let elapsed = start.elapsed();
    let decode_ctx = frame.exec_ctx();
    let final_pref = decode_ctx.fallback_preference();
    let (dec_out, raw_stdout_bytes) =
        decode_top_level_stdout(sink.stdout, final_pref, ephemeral_direct);
    let dec_err = crate::encoding::decode_vec_smart(sink.stderr, final_pref, true);
    decode_ctx.record_lossy_replacements(dec_out.invalid_sequences + dec_err.invalid_sequences);
    let stdout = dec_out.text;
    let mut stderr = dec_err.text;
    append_capture_truncation_notice(&mut stderr, sink.drops.get(0), sink.drops.get(1));
    crate::encoding::append_lossy_encoding_warning(
        &mut stderr,
        stats.lossy_replacements.load(Ordering::Relaxed),
    );
    let (web_tag, hint, source_ref) = {
        let meta = stats.meta.lock();
        let hidden = meta.hidden_failure.clone().filter(|_| exit_code == 0);
        let notes: Vec<String> = meta.hint.iter().cloned().chain(hidden).collect();
        (
            meta.web_tag.clone(),
            (!notes.is_empty()).then(|| notes.join(" · ")),
            meta.source_ref.clone(),
        )
    };
    Ok(RunOutput {
        stdout,
        raw_stdout_bytes,
        stderr,
        exit_code,
        elapsed_ms: elapsed.as_millis(),
        elapsed_us: elapsed.as_micros(),
        used_builtin: stats.used_builtin.load(Ordering::Relaxed),
        used_external: stats.used_external.load(Ordering::Relaxed),
        reaped_helpers: stats.reaped_helpers.load(Ordering::Relaxed),
        timed_out: stats.timed_out.load(Ordering::Relaxed),
        web_tag,
        hint,
        source_ref,
        web_raw_bytes: stats.web_raw_bytes.load(Ordering::Relaxed),
        web_hits: stats.web_hits.load(Ordering::Relaxed),
        web_cached_hits: stats.web_cached_hits.load(Ordering::Relaxed),
    })
}

fn run_route(
    route: Route,
    script: &str,
    frame: &mut PlanFrame,
    stdin: Option<&mut StdinCursor>,
    sink: &mut OutputBuf,
) -> Result<(), String> {
    match route {
        Route::Native(stmts) => {
            let flow = eval_stmt_list(&stmts, frame, stdin, sink)?;
            frame.finish_with(&flow);
            run_exit_trap(frame, sink)
        }
        Route::GitBash(bash) => {
            frame.last_status = run_in_git_bash(&bash, script, frame, stdin, sink)?;
            Ok(())
        }
        Route::Windows(dialect) => {
            frame.last_status = match run_in_windows_shell(&dialect, script, frame, stdin, sink) {
                Ok(code) => code,
                Err(why) => {
                    sink.push_stderr(format!("{why}\n").as_bytes());
                    2
                }
            };
            Ok(())
        }
        Route::Refuse(msg) => Err(msg),
    }
}

/// Runs a compound POSIX command inside a live `session:start`, streaming stdout/stderr bytes
/// immediately via `session_rt.live_sink` and registering active child Job Objects for clean kill.
pub(crate) fn run_plan_in_session(
    cmd: &str,
    resolved_cwd: PathBuf,
    env: HashMap<OsString, OsString>,
    root: Option<PathBuf>,
    abort_flag: Arc<AtomicBool>,
    session_rt: SessionRuntime,
) -> i32 {
    let route = decide_route(cmd, &env, &resolved_cwd, root.as_deref(), false, || git_bash(&env));
    let mut sim_cwd = resolved_cwd.clone();
    let checked = match &route {
        Route::Native(stmts) => validate_plan_static_stmts(stmts, &mut sim_cwd, root.as_deref()),
        Route::GitBash(_) | Route::Windows(_) => Ok(()),
        Route::Refuse(msg) => {
            (session_rt.live_sink)(format!("{msg}\n").as_bytes(), true);
            return 2;
        }
    };
    if let Err(msg) = checked {
        (session_rt.live_sink)(format!("{msg}\n").as_bytes(), true);
        return 1;
    }
    // Share the session's exact `Arc<AtomicBool>` directly inside `ExecStats` so
    // `shutdown_session` publishing cancellation before terminating child jobs is
    // instantaneously visible with zero polling latency.
    let stats = Arc::new(ExecStats::with_abort_flag(abort_flag));
    let mut frame = PlanFrame {
        state: ShellState::default(),
        cwd: resolved_cwd,
        env: Arc::new(env),
        vars: HashMap::new(),
        exported: HashSet::new(),
        arrays: HashMap::new(),
        functions: HashMap::new(),
        positional: Vec::new(),
        last_status: 0,
        pipefail: false,
        errexit: false,
        call_depth: 0,
        loop_depth: 0,
        cmd_subst_count: 0,
        root,
        allowed_read_files: Vec::new(),
        stats,
        parent_abort_flags: Vec::new(),
        abort_event: Some(session_rt.shutdown_event.clone()),
        deadline: None,
        session: Some(session_rt.clone()),
    };

    let mut sink = OutputBuf::from_session(
        runner_win::MAX_PIPE_CAPTURE_BYTES,
        session_rt.live_sink.clone(),
    );
    match run_route(route, cmd, &mut frame, None, &mut sink) {
        Ok(()) => frame.last_status,
        Err(e) => {
            (session_rt.live_sink)(format!("{e}\n").as_bytes(), true);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::shell::run_command;

    /// A fresh folder whose name has two spaces, like many Windows home folders.
    fn spaced_dir(tag: &str) -> std::path::PathBuf {
        let name = format!("fastsh two spaces {tag} {}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/in.txt"), "alpha\nbeta\n").unwrap();
        dir
    }

    async fn check(cases: &[(&str, &str, i32)], cwd: &std::path::Path) {
        for (cmd, stdout, code) in cases {
            let out = run_command(cmd, Some(&cwd.to_string_lossy()), Some(20_000))
                .await
                .unwrap();
            let got = (out.stdout.replace("\r\n", "\n"), out.exit_code);
            assert_eq!(got, (stdout.to_string(), *code), "{cmd}: {}", out.stderr);
        }
    }

    #[tokio::test]
    async fn backslashes_in_double_quotes_are_data_and_paths_still_work() {
        let dir = spaced_dir("quotes");
        let cases = [
            (r#"echo "C:\Users\Ege""#, "C:\\Users\\Ege\n", 0),
            (r#"echo "C:\\Users\\Ege""#, "C:\\Users\\Ege\n", 0),
            (r#"echo "\\\\server\\share""#, "\\\\server\\share\n", 0),
            (r#"x="C:\a b\c"; echo "$x""#, "C:\\a b\\c\n", 0),
            (r#"cat "sub\in.txt""#, "alpha\nbeta\n", 0),
            (r"cat sub\in.txt", "alpha\nbeta\n", 0),
            (r"if true; then cat sub\in.txt; fi", "alpha\nbeta\n", 0),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn escaped_spaces_stay_in_a_program_or_file_path() {
        let dir = spaced_dir("escape");
        std::fs::write(dir.join("sub/tool.cmd"), "@echo ran %~1\r\n").unwrap();
        let forward = dir.to_string_lossy().replace('\\', "/").replace(' ', "\\ ");
        let backward = dir.to_string_lossy().replace(' ', "\\ ");
        let relative = dir
            .strip_prefix(std::env::temp_dir())
            .unwrap()
            .to_string_lossy()
            .into_owned();
        for (cmd, want) in [
            (format!("{forward}/sub/tool.cmd x"), "ran x"),
            (format!(r"{backward}\sub\tool.cmd x"), "ran x"),
            (format!("{forward}/sub/tool.cmd x | cat"), "ran x"),
            (format!("cat {forward}/sub/in.txt"), "alpha\nbeta"),
            (format!(r"cat {backward}\sub\in.txt"), "alpha\nbeta"),
            (
                format!("for i in 1; do cat {forward}/sub/in.txt; done"),
                "alpha\nbeta",
            ),
            (
                r#""%TEMP%\REL\sub\tool.cmd" y"#.replace("REL", &relative),
                "ran y",
            ),
            // Only the program is expanded, and only names that exist.
            ("echo %TEMP%".to_string(), "%TEMP%"),
        ] {
            let out = run_command(&cmd, None, Some(20_000)).await.unwrap();
            assert_eq!(
                out.stdout.replace("\r\n", "\n").trim_end(),
                want,
                "{cmd}: {}",
                out.stderr
            );
            assert_eq!(out.exit_code, 0, "{cmd}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn ansi_c_quotes_decode_everywhere_a_word_may_stand() {
        let dir = spaced_dir("ansi");
        let cases = [
            (r"echo $'a\tb'", "a\tb\n", 0),
            (
                r"echo pre$'\x41\102\u00e9'post $'it\'s'",
                "preAB\u{e9}post it's\n",
                0,
            ),
            (r#"echo "$'no'""#, "$'no'\n", 0),
            (r"printf 'x\ty\n' | cut -d$'\t' -f2", "y\n", 0),
            (
                r#"IFS=$'\n'; for l in $(printf 'a b\nc'); do echo "<$l>"; done"#,
                "<a b>\n<c>\n",
                0,
            ),
            (r#"v=$'a\nb'; echo "${v%%$'\n'*}""#, "a\n", 0),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_program_in_a_read_loop_does_not_swallow_the_other_lines() {
        let dir = spaced_dir("loop");
        std::fs::write(dir.join("arg.cmd"), "@echo got %~1\r\n").unwrap();
        let cases = [
            (
                r#"printf 'a\nb\nc\n' | while read -r f; do ./arg.cmd "$f"; done"#,
                "got a\ngot b\ngot c\n",
                0,
            ),
            // One that does read the input takes the rest of it, as in bash.
            (
                r#"printf 'a\nb\nc\n' | while read -r f; do echo "$f"; findstr .; done"#,
                "a\nb\nc\n",
                0,
            ),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn names_that_differ_from_windows_variables_in_case_are_free() {
        let dir = spaced_dir("names");
        let cases = [
            ("path=/a/b; echo $path", "/a/b\n", 0),
            ("path=zz; cmd.exe /c exit 3; echo $?", "3\n", 0),
            ("for path in x y; do echo $path; done", "x\ny\n", 0),
            ("home=zz; echo $home; echo $Path", "zz\n\n", 0),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn bash_constructs_run_natively() {
        let dir = spaced_dir("native");
        let cases = [
            (
                r#"x=hello; echo "${x^^} ${x^} ${x:1:3} ${x: -2}""#,
                "HELLO Hello ell lo\n",
                0,
            ),
            (
                r#"[[ ab12 =~ ^([a-z]+)([0-9]+)$ ]] && echo "${BASH_REMATCH[2]}""#,
                "12\n",
                0,
            ),
            ("[[ foo == f* && -z '' ]] && echo yes", "yes\n", 0),
            ("for ((i=0;i<3;i++)); do printf $i; done", "012", 0),
            ("i=0; while ((i<3)); do ((i++)); done; echo $i", "3\n", 0),
            ("{ echo b; echo a; } | sort", "a\nb\n", 0),
            (
                "f() { local v=in; echo $v; }; v=out; f; echo $v",
                "in\nout\n",
                0,
            ),
            ("set -- a b 'c d'; shift; echo $# \"$2\"", "2 c d\n", 0),
            (
                "declare -A m; m[a]=1; m[b]=2; echo ${m[a]}${m[b]}",
                "12\n",
                0,
            ),
            (
                "a=(1 2); a+=(3); echo ${a[@]:1:2} ${a[-1]} ${!a[@]}",
                "2 3 3 0 1 2\n",
                0,
            ),
            ("n=08; echo $((10#$n+1)) $((16#ff))", "9 255\n", 0),
            ("echo {01..03} {a..e..2}", "01 02 03 a c e\n", 0),
            (
                "false | true; echo ${PIPESTATUS[0]}${PIPESTATUS[1]}",
                "10\n",
                0,
            ),
            ("trap 'echo bye' EXIT; echo hi; exit 4", "hi\nbye\n", 4),
            (
                "mapfile -t L < sub/in.txt; echo ${#L[@]} ${L[1]}",
                "2 beta\n",
                0,
            ),
            (
                "while IFS=, read -r a b; do echo $b$a; done <<< 1,2",
                "21\n",
                0,
            ),
            ("test 5 -gt 3 -a 2 -lt 1; echo $?", "1\n", 0),
            (
                "dirname /a/b.txt; ls nope 2>/dev/null; echo $?",
                "/a\n2\n",
                0,
            ),
            (
                "declare -i n=5; n+=3; echo $n; rm -f *.none; echo $?",
                "8\n0\n",
                0,
            ),
            (r"printf 'a\nb\n' | sed '1a\more'", "a\nmore\nb\n", 0),
            ("printf '1\\n2\\n3\\n' | sed '1,2c x'", "x\n3\n", 0),
            ("date -u -d '2024-01-31 10:00:00' +%s", "1706695200\n", 0),
            ("date -u -d '2024-01-31 + 3 days' +%F", "2024-02-03\n", 0),
            ("printf '%q %q\\n' 'a b' \"it's\"", "a\\ b it\\'s\n", 0),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_built_in_with_a_flag_it_does_not_know_still_gets_the_input() {
        for name in [
            "rg",
            "grep",
            "cat",
            "head",
            "tail",
            "wc",
            "sort",
            "uniq",
            "sed",
            "awk",
            "jq",
            "cut",
            "tr",
            "nl",
            "fold",
            "iconv",
            "md5sum",
            "sha256sum",
            "diff",
            "xargs",
            "tee",
        ] {
            let args = ["--no-such-flag".to_string()];
            assert!(super::cmd_actually_reads_stdin(name, &args), "{name}");
        }
    }

    #[test]
    fn flags_only_the_real_tool_has_see_the_piped_input_everywhere() {
        let env = crate::runner_win::cached_process_env();
        let Some(bash) = super::git_bash(&env) else {
            return;
        };
        let dir = spaced_dir("fallback");
        let tools = [
            "cat -A",
            "sort --parallel=1",
            "uniq --group",
            "tail --retry",
            "head -z",
            "sed --debug p",
            "nl -d x",
            "cut -z -c1",
            "tr -t ab xy",
            "grep -y A",
            "awk --lint 1",
            "fold -c",
            "xargs -t echo",
        ];
        let compare = async |tool: &str| {
            let dir = dir.join(tool.split(' ').next().unwrap());
            std::fs::create_dir(&dir).unwrap();
            let mut printed = 0;
            for shape in [
                "printf 'b\\na\\n' | TOOL",
                "for i in 1; do printf 'b\\na\\n' | TOOL; done",
                "f() { TOOL; }; printf 'b\\na\\n' | f",
                "echo \"$(printf 'b\\na\\n' | TOOL)\"",
            ] {
                let script = shape.replace("TOOL", tool);
                std::fs::write(dir.join("t.sh"), &script).unwrap();
                let real = std::process::Command::new(&bash)
                    .args(["t.sh"])
                    .current_dir(&dir)
                    .output()
                    .unwrap();
                let real = String::from_utf8_lossy(&real.stdout).into_owned();
                let out = run_command(&script, Some(&dir.to_string_lossy()), Some(20_000))
                    .await
                    .unwrap();
                assert_eq!(out.stdout, real, "{script}: {}", out.stderr);
                printed += real.len();
            }
            assert!(printed > 0, "{tool} printed nothing");
        };
        // Every shape starts two shells, so a few tools are compared at a time.
        std::thread::scope(|scope| {
            for part in tools.chunks(4) {
                let compare = &compare;
                scope.spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    runtime.block_on(async {
                        for tool in part {
                            compare(tool).await;
                        }
                    });
                });
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn rg_numbers_lines_for_the_reader_but_not_for_a_program() {
        let dir = spaced_dir("rgnum");
        std::fs::write(dir.join("f.txt"), "x1\nx1\nx2\n").unwrap();
        let cases = [
            ("rg x1 f.txt", "1:x1\n2:x1\n", 0),
            ("rg x f.txt | head -1", "1:x1\n", 0),
            ("rg x1 f.txt; echo end", "1:x1\n2:x1\nend\n", 0),
            (
                "rg -o 'x[0-9]' f.txt | sort | uniq -c",
                "      2 x1\n      1 x2\n",
                0,
            ),
            ("n=$(rg x2 f.txt); echo \"[$n]\"", "[x2]\n", 0),
            ("rg x2 f.txt > o.txt; cat o.txt", "x2\n", 0),
            ("rg x2 f.txt | head -1 | wc -c", "3\n", 0),
            ("{ rg x2 f.txt; } | cat", "x2\n", 0),
            ("rg -n x2 f.txt | cat", "3:x2\n", 0),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn timeout_ends_the_whole_command_and_keeps_its_output() {
        let dir = spaced_dir("timeout");
        let slow = "@echo early\r\n@ping -n 30 127.0.0.1 >nul\r\n@echo late\r\n";
        std::fs::write(dir.join("slow.cmd"), slow).unwrap();
        let start = std::time::Instant::now();
        let cases = [
            ("timeout 1 ./slow.cmd; echo $?", "early\n124\n", 0),
            (
                "timeout -k 1 -s KILL 0.5s ./slow.cmd | cat; echo ok",
                "early\nok\n",
                0,
            ),
            ("timeout --preserve-status 0.3 sleep 9; echo $?", "143\n", 0),
            (
                "printf 'x\\n' | timeout 5 cat; timeout 2m cmd.exe /c exit 3; echo $?",
                "x\n3\n",
                0,
            ),
            ("timeout 5 echo hi", "hi\n", 0),
            ("timeout nonsense echo hi 2>/dev/null; echo $?", "125\n", 0),
        ];
        check(&cases, &dir).await;
        assert!(start.elapsed().as_secs() < 20);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn seq_counts_like_gnu_seq() {
        let dir = spaced_dir("seq");
        let cases = [
            ("seq 3", "1\n2\n3\n", 0),
            ("seq 5 -2 1 | tr '\\n' ' '", "5 3 1 ", 0),
            ("seq -s, 2 4", "2,3,4\n", 0),
            ("seq -w 8 10", "08\n09\n10\n", 0),
            ("seq 0 0.5 1", "0.0\n0.5\n1.0\n", 0),
            ("seq 3 1; seq 1 0 2 2>/dev/null; echo $?", "1\n", 0),
            ("for i in $(seq 2); do echo $i; done", "1\n2\n", 0),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn route(script: &str, has_root: bool, bash: Option<&str>) -> super::Route {
        let env = crate::runner_win::cached_process_env();
        let cwd = std::env::temp_dir();
        let root = has_root.then_some(cwd.as_path());
        super::decide_route(script, &env, &cwd, root, false, || bash.map(Into::into))
    }

    #[tokio::test]
    async fn scripts_for_a_windows_shell_run_there_and_nowhere_else() {
        let dir = spaced_dir("windows");
        let cwd = dir.to_string_lossy().into_owned();
        for (script, want, shell) in [
            (
                "Get-ChildItem sub | ForEach-Object { $_.Name }",
                "in.txt\n",
                "via PowerShell",
            ),
            ("set FSH_X=7&& set FSH_X", "FSH_X=7\n", "via cmd.exe"),
            ("type sub\\in.txt", "alpha\nbeta\n", "via cmd.exe"),
            ("dir /b sub\\in.txt", "in.txt\n", "via cmd.exe"),
            ("Get-Content sub\\in.txt", "alpha\nbeta\n", "via PowerShell"),
            (
                "copy sub\\in.txt b.txt >nul & type b.txt",
                "alpha\nbeta\n",
                "via cmd.exe",
            ),
        ] {
            let out = run_command(script, Some(&cwd), Some(30_000)).await.unwrap();
            assert_eq!(
                out.stdout.replace("\r\n", "\n"),
                want,
                "{script}: {}",
                out.stderr
            );
            assert_eq!(out.exit_code, 0, "{script}");
            assert!(out.hint.is_some_and(|h| h.starts_with(shell)), "{script}");
        }
        // The fence cannot limit another shell.
        let fenced = crate::shell::run_command_with_root(
            "Set-Content new.txt x",
            Some(&cwd),
            None,
            Some(&dir),
        );
        let out = fenced.await.unwrap();
        assert_eq!((out.exit_code, out.stdout.as_str()), (2, ""));
        assert!(out.stderr.contains("nothing ran"), "{}", out.stderr);
        assert!(!dir.join("new.txt").exists());
        // What Bash runs stays here.
        for script in [
            "set -- a=1; echo $1",
            "set a=1",
            "echo x > $null",
            "sort a.txt",
        ] {
            assert!(
                matches!(route(script, false, None), super::Route::Native(_)),
                "{script}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn wc_columns_are_as_wide_as_the_size_of_the_files() {
        let dir = spaced_dir("wc");
        std::fs::write(dir.join("a"), "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n").unwrap();
        std::fs::write(dir.join("b"), "1\n2\n").unwrap();
        // Recorded from Git Bash.
        let cases = [
            ("wc -l a b", "10 a\n 2 b\n12 total\n", 0),
            ("wc a b", "10 10 21 a\n 2  2  4 b\n12 12 25 total\n", 0),
            ("wc -l a", "10 a\n", 0),
            ("wc a; wc -lw < a", "10 10 21 a\n10 10\n", 0),
            ("cat a | wc", "     10      10      21\n", 0),
            ("cat a | wc -l", "10\n", 0),
            ("wc a - < b", "10 10 21 a\n 2  2  4 -\n12 12 25 total\n", 0),
            ("wc -lc a nope 2>/dev/null", "10 21 a\n10 21 total\n", 1),
            (
                "wc -l /dev/null a",
                "      0 /dev/null\n     10 a\n     10 total\n",
                0,
            ),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_last_line_without_a_newline_stays_without_one() {
        let dir = spaced_dir("newline");
        std::fs::write(dir.join("f"), "a\nb").unwrap();
        // Recorded from Git Bash.
        let cases = [
            ("printf 'hello' | sed 's/h/H/'", "Hello", 0),
            (
                "sed p f; echo '|'; sed -n '$p' f; echo '|'",
                "a\na\nb\nb|\nb|\n",
                0,
            ),
            (
                "sed '$i\\x' f; echo '|'; sed '$a\\y' f",
                "a\nx\nb|\na\nb\ny\n",
                0,
            ),
            ("sed s/x/y/ f f; sed '$d' f", "a\nb\na\nba\n", 0),
            ("sed -i s/b/B/ f; cat f; echo '|'", "a\nB|\n", 0),
            ("printf 'abc' | fold -w 2; echo '|'", "ab\nc|\n", 0),
            ("sed 2q f; echo '|'", "a\nB\n|\n", 0),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn jq_with_n_still_gets_the_input_its_filter_asks_for() {
        let dir = spaced_dir("jq");
        std::fs::write(dir.join("n"), "1\n2\n").unwrap();
        let cases = [
            ("echo 1 | jq -n 'input'", "1\n", 0),
            ("jq -nc '[inputs]' < n", "[1,2]\n", 0),
            ("for i in 1; do jq -nc '[inputs]' < n; done", "[1,2]\n", 0),
            // Without them the input stays for the next command.
            ("{ jq -n 5; cat; } < n", "5\n1\n2\n", 0),
            (
                "printf '1\\n2\\n' | jq -c --args '[.,$ARGS.positional]' a b",
                "[1,[\"a\",\"b\"]]\n[2,[\"a\",\"b\"]]\n",
                0,
            ),
            (
                "printf '1\\n' | jq -c --jsonargs '[.,$ARGS.positional]' 3 4",
                "[1,[3,4]]\n",
                0,
            ),
            ("printf '5\\n' | jq -nc --slurpfile v - '$v'", "[5]\n", 0),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn single_quoted_scripts_are_checked_before_the_start() {
        for script in ["echo first; sed '$!N;P;D' f", "echo first; sed \"\\$!N\" f"] {
            assert!(
                matches!(route(script, true, None), super::Route::Refuse(_)),
                "{script}"
            );
            let bash = super::git_bash(&crate::runner_win::cached_process_env());
            if let Some(bash) = bash.as_ref().and_then(|b| b.to_str()) {
                assert!(
                    matches!(route(script, false, Some(bash)), super::Route::GitBash(_)),
                    "{script}"
                );
            }
        }
    }

    #[tokio::test]
    async fn the_null_variable_of_powershell_is_the_null_device() {
        let dir = spaced_dir("null");
        let cases = [
            ("cat nope 2>$null; echo $?", "1\n", 0),
            ("cat nope 2> $null || echo none", "none\n", 0),
            (
                "echo x >$null; echo y >> $NULL; cat sub/in.txt nope *>$null; echo $?",
                "1\n",
                0,
            ),
            ("null=out.txt; echo x >$null; cat out.txt", "x\n", 0),
            ("set -- 1 2 3; echo ${!#} ${!1}", "3 1\n", 0),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_script_is_refused_before_it_starts_when_nothing_can_run_it() {
        let unsupported = [
            "echo first; getopts ab o",
            "echo first; f() { jobs; }; true",
            "echo first; echo \"$(readonly x=y)\"",
            "echo first; umask u=rwx",
            "echo first; ulimit -a",
            "echo first; hash",
            "echo first; command -- jobs",
            "echo first; exec -- jobs",
            "echo first; exec -a x ls",
            "echo first; builtin caller",
            "echo first; if false; then jobs() { :; }; fi; jobs",
            "echo first; false && jobs() { :; }; jobs",
            "echo first; (jobs() { :; }); jobs",
            "echo first; set +B; echo {a,b}",
            "echo first; set +o braceexpand",
            "echo \"$LINENO\"; echo LINENO=1",
            "SECONDS=0; echo $SECONDS",
            "echo $HOSTTYPE; HOSTTYPE=x",
            "echo first; UID=5",
            "echo first; printf '%(%Y)T' -1",
            "echo first; cd \"$x\"; source nope.sh",
            "echo first; cat <(echo x)",
            "echo first; echo ${x@A}",
            "echo first; echo a | { echo $LINENO; }",
            "echo first; echo \"unterminated",
            "echo first; eval \"$cmd\"",
            "echo first; exec 3>f",
            "echo first; shopt -s extglob",
        ];
        for script in unsupported {
            for (root, bash) in [(false, None), (true, Some("C:/Git/bin/bash.exe"))] {
                match route(script, root, bash) {
                    super::Route::Refuse(why) => assert_eq!(why.lines().count(), 1, "{why}"),
                    _ => panic!("{script} must not start"),
                }
            }
            let taken = route(script, false, Some("C:/Git/bin/bash.exe"));
            assert!(matches!(taken, super::Route::GitBash(_)), "{script}");
        }
        // Git Bash has no `slice`.
        let mixed = route("slice a.txt:1-2; jobs", false, Some("C:/Git/bin/bash.exe"));
        assert!(matches!(mixed, super::Route::Refuse(why) if why.contains("slice")));
    }

    #[test]
    fn a_supported_script_never_asks_for_another_shell() {
        let env = crate::runner_win::cached_process_env();
        for script in [
            "echo hi",
            "for f in *.rs; do wc -l \"$f\"; done",
            "x=$(date +%Y); echo ${x:0:2}",
            "slice a.txt:1-2 | head -1",
            "eval 'echo hi'",
            "umask 022; umask; hash -r; ulimit; ulimit -f; alias ll='ls -l'; unalias ll",
            "command -- echo a; command -p echo b; builtin echo c; exec -- echo d",
            "jobs() { echo mine; }; jobs; { fg() { :; }; }; fg",
            "printf '%s\\n' '%(x)'; printf -v y '%s' '%(x)'",
            "HOSTTYPE=x; echo $HOSTTYPE; for OPTARG in 1; do echo $OPTARG; done",
            "set -B; set -o braceexpand",
            "type ls; type cargo",
        ] {
            let route = super::decide_route(script, &env, std::path::Path::new("."), None, false, || {
                panic!("{script} runs natively")
            });
            assert!(matches!(route, super::Route::Native(_)), "{script}");
        }
    }

    #[tokio::test]
    async fn small_shell_settings_answer_like_bash() {
        let dir = spaced_dir("settings");
        std::fs::write(dir.join("sub/lib.sh"), "greet() { echo lib; }\n").unwrap();
        std::fs::write(dir.join("sub/bad.sh"), "jobs\n").unwrap();
        let cases = [
            (
                "umask; umask 77; umask; umask -S; (umask 0); umask -p",
                "0022\n0077\nu=rwx,g=,o=\numask 0077\n",
                0,
            ),
            ("ulimit; ulimit -Sf", "unlimited\nunlimited\n", 0),
            (
                "hash -r; hash cat cd; echo $?; hash no-such-tool 2>/dev/null; echo $?",
                "0\n1\n",
                0,
            ),
            (
                "alias b=\"it's\" a='x y'; alias; alias a; unalias a; alias a 2>/dev/null; echo $?",
                "alias a='x y'\nalias b='it'\\''s'\nalias a='x y'\n1\n",
                0,
            ),
            (
                "cd() { echo \"to $1\"; builtin cd \"$1\"; }; cd sub; cat in.txt",
                "to sub\nalpha\nbeta\n",
                0,
            ),
            (
                "builtin cat 2>&1; echo $?",
                "builtin: cat: not a shell builtin\n1\n",
                0,
            ),
            ("exec -- echo a; echo never", "a\n", 0),
            ("cd sub && source lib.sh && greet", "lib\n", 0),
            ("source sub/lib.sh; cd sub; . ./lib.sh; greet", "lib\n", 0),
        ];
        check(&cases, &dir).await;
        // The name is only known at run time: say so, and do not go on.
        let cwd = dir.to_string_lossy().into_owned();
        let out = run_command("c=jobs; $c; echo after", Some(&cwd), Some(20_000))
            .await
            .unwrap();
        assert_eq!((out.stdout.as_str(), out.exit_code), ("", 2));
        assert_eq!(out.stderr, "not supported by fastsh: jobs\n");
        // The sourced file is checked in the folder it is read from.
        let out = crate::shell::run_command_with_root(
            "echo first; cd sub; source bad.sh",
            Some(&cwd),
            Some(20_000),
            Some(&dir),
        )
        .await
        .unwrap();
        assert_eq!(
            (out.stdout.as_str(), out.exit_code),
            ("", 2),
            "{}",
            out.stderr
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn grep_reads_its_input_like_gnu_grep() {
        let dir = spaced_dir("grepin");
        let cases = [
            ("printf 'a\\nb\\n' | grep b -", "b\n", 0),
            ("printf 'a\\nb\\n' | grep -n b", "2:b\n", 0),
            (
                "printf 'alp\\n' | grep alp - sub/in.txt",
                "(standard input):alp\nsub/in.txt:alpha\n",
                0,
            ),
            (
                "printf 'alp\\n' | grep -c alp sub/in.txt -",
                "sub/in.txt:1\n(standard input):1\n",
                0,
            ),
            ("printf 'alp\\n' | grep -H alp", "(standard input):alp\n", 0),
            (
                "printf 'x\\n' | grep -rn beta | tr '\\\\' /",
                "sub/in.txt:2:beta\n",
                0,
            ),
            ("{ grep -m1 alpha; cat; } < sub/in.txt", "alpha\nbeta\n", 0),
            ("{ grep -c -m1 a; cat; } < sub/in.txt", "1\nbeta\n", 0),
            ("{ grep -m1 -v alpha; cat; } < sub/in.txt", "beta\n", 0),
            ("{ grep -m5 a; cat; } < sub/in.txt", "alpha\nbeta\n", 0),
            ("{ grep -m0 a; cat; } < sub/in.txt", "alpha\nbeta\n", 0),
            ("grep -c x < /dev/null; echo $?", "0\n1\n", 0),
            ("true | grep x || echo none", "none\n", 0),
            ("grep x", "", 1),
        ];
        check(&cases, &dir).await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_refused_script_leaves_no_trace() {
        let dir = spaced_dir("refuse");
        let out = crate::shell::run_command_with_root(
            "echo x > made.txt; jobs",
            Some(&dir.to_string_lossy()),
            Some(20_000),
            Some(&dir),
        )
        .await
        .unwrap();
        assert_eq!(out.exit_code, 2, "{}", out.stdout);
        assert!(out.stderr.contains("jobs"), "{}", out.stderr);
        assert_eq!(out.stderr.trim_end().lines().count(), 1, "{}", out.stderr);
        assert!(!dir.join("made.txt").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_proc_sub_native_windows_consumer_refused() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_proc_sub_native_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let bash_bin = base.join("bin");
        let usr_bin = base.join("usr").join("bin");
        let native_bin = base.join("native");
        std::fs::create_dir_all(&bash_bin).unwrap();
        std::fs::create_dir_all(&usr_bin).unwrap();
        std::fs::create_dir_all(&native_bin).unwrap();

        let bash_exe = bash_bin.join("bash.exe");
        std::fs::write(&bash_exe, b"").unwrap();
        std::fs::write(usr_bin.join("comm.exe"), b"").unwrap();
        std::fs::write(native_bin.join("native_tool.exe"), b"").unwrap();

        let mut env = crate::runner_win::cached_process_env();
        env.retain(|k, _| !k.to_string_lossy().eq_ignore_ascii_case("PATH"));
        env.insert(
            std::ffi::OsString::from("PATH"),
            native_bin.as_os_str().to_os_string(),
        );

        let route_kind = |r: &super::Route| match r {
            super::Route::Native(_) => "Native",
            super::Route::GitBash(_) => "GitBash",
            super::Route::Windows(_) => "Windows",
            super::Route::Refuse(_) => "Refuse",
        };

        let r_native = super::decide_route(
            r#"native_tool --check <(echo "const x = 1;")"#,
            &env,
            &base,
            None,
            false,
            || Some(bash_exe.clone()),
        );
        match r_native {
            super::Route::Refuse(msg) => {
                assert!(msg.contains("native_tool"), "msg={msg}");
                assert!(msg.contains("/proc/.../fd/N"), "msg={msg}");
            }
            ref other => panic!(
                "expected Refuse for native executable, got {}",
                route_kind(other)
            ),
        }

        let r_msys = super::decide_route(
            "comm <(echo a) <(echo b)",
            &env,
            &base,
            None,
            false,
            || Some(bash_exe.clone()),
        );
        assert!(
            matches!(r_msys, super::Route::GitBash(_)),
            "expected GitBash for MSYS tool comm, got {}",
            route_kind(&r_msys)
        );

        // A shell script without an extension runs in Git Bash, which gives it a working path.
        std::fs::write(base.join("script"), b"#!/bin/sh\ncat \"$1\"\n").unwrap();
        let r_script = super::decide_route(
            "./script <(echo a)",
            &env,
            &base,
            None,
            false,
            || Some(bash_exe.clone()),
        );
        assert!(
            matches!(r_script, super::Route::GitBash(_)),
            "expected GitBash for a shell script, got {}",
            route_kind(&r_script)
        );

        let r_diff = super::decide_route(
            "diff -u <(echo a) <(echo b)",
            &env,
            &base,
            None,
            false,
            || Some(bash_exe.clone()),
        );
        assert!(
            matches!(r_diff, super::Route::Native(_)),
            "expected Native for diff <(...), got {}",
            route_kind(&r_diff)
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn git_bash_takes_over_a_whole_script() {
        if super::git_bash(&crate::runner_win::cached_process_env()).is_none() {
            return;
        }
        let dir = spaced_dir("handover");
        let cases = [
            (
                "echo a > f; hash -r; cat f; echo $LINENO; exit 5",
                "a\n1\n",
                5,
            ),
            ("shopt -s extglob\nls sub/!(x).txt", "sub/in.txt\n", 0),
            ("comm -12 <(echo a) <(echo a)", "a\n", 0),
            ("(sleep 0.3; echo late) & wait; echo end", "late\nend\n", 0),
        ];
        check(&cases, &dir).await;
        // Other tests of this process may hand scripts over at the same time.
        let leftover = || {
            let prefix = format!("fastsh-{}-", std::process::id());
            std::fs::read_dir(std::env::temp_dir())
                .unwrap()
                .flatten()
                .any(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.starts_with(&prefix) && name.ends_with(".sh")
                })
        };
        let start = std::time::Instant::now();
        while leftover() {
            assert!(
                start.elapsed().as_secs() < 10,
                "a script file was left behind"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn compound_posix_control_flow_heredocs_arrays_and_procsub() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_plan_t_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // 1. while read preserving remaining lines across echo body
        let r1 = run_command(
            "printf 'p q\\nr s\\n' | while read -r a b; do echo \"$b-$a\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r1.exit_code, 0);
        assert_eq!(r1.stdout.lines().collect::<Vec<_>>(), vec!["q-p", "s-r"]);

        // 2. Recursive function with arithmetic on positional $1
        let r2 = run_command(
            "d() { if [ $1 -lt 10 ]; then d $(( $1 + 1 )); else echo \"deep$1\"; fi; }; d 0",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r2.exit_code, 0);
        assert_eq!(r2.stdout.trim(), "deep10");

        // 3. Indexed arrays, multi-expansion inside double quotes, and literal ${X/a/b}
        let r3 = run_command(
            "a=(one \"two three\" four); echo \"${a[0]}|${a[1]}|${#a[@]}\"; for e in \"${a[@]}\"; do echo \"[$e]\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r3.exit_code, 0);
        assert_eq!(
            r3.stdout.lines().collect::<Vec<_>>(),
            vec!["one|two three|3", "[one]", "[two three]", "[four]"]
        );

        // 4. Heredocs (unquoted, single-quoted, <<- tab-strip, multi FIFO) & herestring
        let r4 = run_command(
            "X=hi; cat <<EOF\n$X $((2+3))\nEOF\ncat <<'EOF'\n$X\nEOF\ncat <<-EOF\n\ttabbed\n\tEOF\ncat <<< \"hs\"",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r4.exit_code, 0);
        assert_eq!(
            r4.stdout.lines().collect::<Vec<_>>(),
            vec!["hi 5", "$X", "tabbed", "hs"]
        );

        // 5. diff <(...) with trailing-LF sensitivity and output redirect
        let r5 = run_command(
            "diff <(printf 'a') <(printf 'a\\n') >/dev/null; echo \"rc=$?\"",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r5.exit_code, 0);
        assert_eq!(r5.stdout.trim(), "rc=1");

        // 6. case + pipefail
        let r6 = run_command(
            "set -o pipefail; false | true; echo \"pf=$?\"; case kiwi in a) echo A;; kiwi|lime) echo K;; esac",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r6.exit_code, 0);
        assert_eq!(r6.stdout.lines().collect::<Vec<_>>(), vec!["pf=1", "K"]);

        // 7. Double-quoted POSIX escapes (`\\`, `\(`, `\)`, `\'`, `\"`, `\$`)
        let r7 = run_command(
            r#"printf '%s\n' "q\"q b\\s \$HOME it\'s fn\(" "#,
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r7.exit_code, 0);
        assert_eq!(r7.stdout.trim(), r#"q"q b\s $HOME it\'s fn\("#);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn plan_budget_and_shim_matcher_invariants() {
        use crate::output::{plan_budget, ToolKind};
        assert_eq!(plan_budget("claude-code", ToolKind::Batch, false, None, None), 16_384);
        assert_eq!(plan_budget("codex", ToolKind::Batch, true, None, None), 32_768);
        assert_eq!(plan_budget("antigravity", ToolKind::Run, true, None, None), 8_800);
        assert_eq!(plan_budget("unknown", ToolKind::Batch, true, None, None), 8_800);
        assert_eq!(plan_budget("claude-code", ToolKind::Run, true, Some(0), None), 0);
        assert_eq!(plan_budget("claude-code", ToolKind::Run, true, None, Some(5_000)), 5_000);
    }

    #[tokio::test]
    async fn footer_names_a_failure_that_the_end_of_a_pipeline_hides_issue226() {
        let dir = std::env::temp_dir().join(format!("fastsh_hidden_fail_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "one\ntwo\n").unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        for (cmd, note) in [
            ("ls nope 2>&1 | cat", Some("`ls` before the pipe failed: exit 2")),
            ("cmd /c exit 3 | wc -l", Some("`cmd` before the pipe failed: exit 3")),
            ("X=1 cmd.exe /c exit 3 | cat | cat", Some("`cmd` before the pipe failed: exit 3")),
            ("cat a.txt && ls nope | tail -n 1", Some("`ls` before the pipe failed: exit 2")),
            ("n=$(ls nope | wc -l); echo $n", Some("`ls` before the pipe failed: exit 2")),
            ("(cd . && cmd /c exit 4) | cat", Some("a step before the pipe failed: exit 4")),
            ("cat a.txt | wc -l", None),
            ("rg nothing a.txt | head -n 1", None),
            // 1 is a normal answer of most programs, but not of a build or test tool.
            ("cmd /c exit 1 | cat", None),
            ("which nothing-here | cat", None),
            ("echo a.txt | xargs rg nothing | cat", None),
            ("ls nope 2>/dev/null | wc -l", None),
            ("cmd /c exit 3 >/dev/null 2>&1 | cat", Some("`cmd` before the pipe failed: exit 3")),
            ("seq 1 200000 | head -n 1", None),
            ("! ls nope | false", None),
        ] {
            let r = run_command(cmd, Some(&cwd), Some(10_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(r.hint.as_deref(), note, "{cmd}");
        }
        let step = |script: &str| super::parse_script(script).unwrap().remove(0);
        for (script, status, noted) in [
            ("cargo test", 1, true),
            (r"C:\\tools\\NPM.cmd test", 1, true),
            ("git grep x", 1, false),
            ("git grep x", 128, true),
            ("xargs rg x", 123, false),
            ("xargs nope", 127, true),
            ("robocopy a b", 3, false),
            ("robocopy a b", 8, true),
            ("pytest 2>/dev/null", 1, false),
        ] {
            let note = super::hidden_failure(&step(script), status);
            assert_eq!(note.is_some(), noted, "{script}: {status}");
        }
        // The exit code already tells these two.
        for cmd in ["set -o pipefail; ls nope | cat", "ls nope | cat; false"] {
            let r = run_command(cmd, Some(&cwd), Some(10_000)).await.unwrap();
            assert_ne!(r.exit_code, 0, "{cmd}");
            assert_eq!(r.hint, None, "{cmd}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v2_qa_regressions_redirects_cancel_pipefail_raw_diff_sparse_and_case() {
        use crate::shell::{run_command_with_root_cancel, CancelHandle};

        let base = std::env::temp_dir().join(format!(
            "fastsh_v2_qa_reg_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // #01 Combined diff &> preserves bytes, missing parent fails, > fa > fb creates both
        let r_both = run_command("diff <(echo x) <(echo y) &> both", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_both.exit_code, 1);
        let both_bytes = std::fs::read(base.join("both")).unwrap();
        let r_one = run_command("diff <(echo x) <(echo y) > one 2>&1", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_one.exit_code, 1);
        let one_bytes = std::fs::read(base.join("one")).unwrap();
        assert_eq!(both_bytes, one_bytes);
        assert_eq!(both_bytes, b"1c1\n< x\n---\n> y\n");

        let r_miss = run_command(
            "diff <(echo x) <(echo x) 2> missing_dir/err",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_ne!(r_miss.exit_code, 0);

        let r_ab = run_command("diff <(echo x) <(echo y) > fa > fb", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_ab.exit_code, 1);
        assert!(base.join("fa").is_file());
        assert_eq!(std::fs::read(base.join("fb")).unwrap(), one_bytes);

        // #02 Live cancellation stops in-flight compound loop and kills running child
        let began = base.join("cancel_began");
        let after = base.join("cancel_after");
        let later = base.join("cancel_later");
        let began_s = began.to_string_lossy().replace('\\', "/");
        let after_s = after.to_string_lossy().replace('\\', "/");
        let cancel = CancelHandle::new();
        let cancel_bg = cancel.clone();
        let began_bg = began.clone();
        let trigger = tokio::spawn(async move {
            let dl = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !began_bg.exists() && std::time::Instant::now() < dl {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            cancel_bg.cancel();
        });
        let cancel_cmd = format!(
            "for i in 1 2; do python -c \"import time; open('{began_s}','w').write('1'); time.sleep(0.8); open('{after_s}','w').write('1')\"; echo yes > cancel_later; done"
        );
        let _ = run_command_with_root_cancel(&cancel_cmd, Some(&cwd), Some(10_000), Some(&base), Some(cancel))
            .await;
        let _ = trigger.await;
        tokio::time::sleep(std::time::Duration::from_millis(950)).await;
        assert!(began.exists(), "child should have started");
        assert!(!after.exists(), "cancelled child must be terminated before writing 'after'");
        assert!(!later.exists(), "cancelled loop must not execute subsequent commands");

        // #04 Intermediate pipeline stderr preserved under pipefail
        let r_pf = run_command("set -o pipefail; cat no_such_file_xyz | cat", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_pf.exit_code, 1);
        assert!(
            !r_pf.stderr.trim().is_empty(),
            "intermediate pipeline stderr must not disappear"
        );

        // #05 Proc-sub aborts immediately at byte 2,097,153 without waiting for producer sleep
        let past = base.join("ps_past");
        let past_s = past.to_string_lossy().replace('\\', "/");
        let t0 = std::time::Instant::now();
        let r_ov = run_command(
            &format!(
                "diff <(python -c \"import sys,time; sys.stdout.buffer.write(b'A'*2097153); sys.stdout.buffer.flush(); time.sleep(0.9); open('{past_s}','w').write('1')\") <(echo ok)"
            ),
            Some(&cwd),
            Some(10_000),
        )
        .await
        .unwrap();
        let ov_ms = t0.elapsed().as_millis();
        assert_eq!(r_ov.exit_code, 2);
        assert!(ov_ms < 850, "overflow abort took too long: {ov_ms}ms");
        tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
        assert!(!past.exists(), "overflowed producer must be killed before touching 'past'");

        // #10 Nested quoting inside command substitution preserves exact bytes
        let r_sq = run_command(r#"printf '%s' "$(echo 'a\\b')""#, Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_sq.exit_code, 0);
        assert_eq!(r_sq.stdout, r"a\\b");
        let r_dq = run_command(r#"printf '%s' "$(echo "a\\b")""#, Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_dq.exit_code, 0);
        assert_eq!(r_dq.stdout, r"a\b");

        // #11 Redirects dispatch functions and wrap whole loops
        let r_fn = run_command("f() { echo good; echo bad >&2; }; f > fn_out 2> fn_err", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_fn.exit_code, 0);
        assert_eq!(std::fs::read_to_string(base.join("fn_out")).unwrap().trim(), "good");
        assert_eq!(std::fs::read_to_string(base.join("fn_err")).unwrap().trim(), "bad");

        let r_lp = run_command("for x in a b; do echo $x; done > loop.txt", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_lp.exit_code, 0);
        assert_eq!(
            std::fs::read_to_string(base.join("loop.txt")).unwrap().lines().collect::<Vec<_>>(),
            vec!["a", "b"]
        );

        // #12 Mixed here-inputs keep left-to-right source order
        let r_h1 = run_command("cat <<< one <<B\ndos\nB", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_h1.stdout.trim(), "dos");
        let r_h2 = run_command("cat <<B <<< one\ndos\nB", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_h2.stdout.trim(), "one");

        // #13 Raw non-UTF8 byte differences in diff
        std::fs::write(base.join("raw0"), [0x80u8]).unwrap();
        std::fs::write(base.join("raw1"), [0x81u8]).unwrap();
        let r_raw_diff = run_command("diff <(cat raw0) <(cat raw1)", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_raw_diff.exit_code, 1);
        let r_raw_eq = run_command("diff <(cat raw0) <(cat raw0)", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_raw_eq.exit_code, 0);

        // #17 Sparse arrays distinguish holes from explicitly empty elements
        let r_sp = run_command(
            "a=(hello); a[1]=\"\"; a[3]=world; printf '%s:' \"${#a[@]}\"; for x in \"${a[@]}\"; do printf '[%s]' \"$x\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_sp.exit_code, 0);
        assert_eq!(r_sp.stdout, "3:[hello][][world]");

        // #18 Case-sensitive shell locals
        let r_cs = run_command(
            "X=old; x=new; for y in 1; do echo \"$X $x\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_cs.exit_code, 0);
        assert_eq!(r_cs.stdout.trim(), "old new");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn many_long_pipelines_at_once_all_finish() {
        let line = format!("sleep 0.2{} | wc -c", " | cat".repeat(47));
        let run = || run_command(&line, None, Some(30_000));
        for done in futures::future::join_all((0..4).map(|_| run())).await {
            let done = done.unwrap();
            assert_eq!((done.exit_code, done.stdout.trim()), (0, "0"), "{}", done.stderr);
        }
    }

    #[tokio::test]
    async fn a_consumer_that_has_enough_ends_a_slow_producer() {
        let slow = "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do echo $i; sleep 0.5; done";
        for (consumer, want) in [
            ("grep -m1 1", "1\n"),
            ("grep -m2 -c 1", "2\n"),
            ("grep -q 2 && echo yes", "yes\n"),
            ("grep -A1 -m1 1", "1\n2\n"),
            ("grep -v -m1 1", "2\n"),
            ("rg -m1 2", "2\n"),
            ("sed 2q", "1\n2\n"),
            ("sed -n '/2/{p;q}'", "2\n"),
            ("sed '$d;1q'", "1\n"),
            ("sed -n '1,/2/p;2q'", "1\n2\n"),
            ("sed '1q;$d'", "1\n"),
            ("grep -q -A9 2 && echo yes", "yes\n"),
            ("grep -l -C9 2", "(standard input)\n"),
            ("grep -m0 2 || echo no", "no\n"),
            ("grep -q -m0 2 || echo no", "no\n"),
        ] {
            let start = std::time::Instant::now();
            let line = format!("{{ {slow}; }} | {consumer}");
            let run = run_command(&line, None, Some(20_000)).await.unwrap();
            assert_eq!((run.exit_code, run.stdout.as_str()), (0, want), "{line}: {}", run.stderr);
            assert!(start.elapsed().as_secs() < 6, "{consumer}: {:?}", start.elapsed());
        }
        // Without a reason to stop, the whole input counts.
        for (line, want) in [
            ("seq 30000 | grep -m1 29999", "29999\n"),
            ("seq 30000 | sed -n '29999{p;q}'", "29999\n"),
            ("seq 30000 | sed -n '$p;30001q'", "30000\n"),
            ("printf 'a\\nb' | sed 2q", "a\nb\n"),
            ("printf 'a\\nb' | sed 3q", "a\nb"),
            ("printf 'a\\nb' | grep -m1 b", "b\n"),
            // The line that quits is also the last one.
            ("printf 'only\\n' | sed '$d;1q'", ""),
            ("printf 'only\\n' | sed '$s/only/GOOD/;1q'", "GOOD\n"),
            ("printf '1\\n2\\n' | sed '$d;2q'", "1\n"),
            ("printf '1\\n2\\n' | sed '2,$c end\n2q'", "1\nend\n"),
            ("printf '1\\n2\\n' | sed '$!d;2q'", "2\n"),
            // The text of `a`, `i` and `c` knows the usual escapes, as recorded from GNU sed.
            (r"printf '1\n' | sed '1a x\ny'", "1\nx\ny\n"),
            (r"printf '1\n' | sed '1a\x\ty\\n'", "1\nx\ty\\n\n"),
            (r"printf '1\n' | sed '1a \nx'", "1\nnx\n"),
            (r"printf '1\n' | sed '1c\nA\nB'", "nA\nB\n"),
            (r"printf '1\n' | sed '1i\\n---'", "\n---\n1\n"),
            (r"printf '1\n' | sed '1a a\x41b'", "1\naAb\n"),
            (r"printf 'a\0b\nc\n' | sed 1q | wc -c", "4\n"),
            // UTF-16 and other encodings are read as a whole.
            (r"printf '\xff\xfea\x00\n\x00b\x00\n\x00' | sed 1q", "a\n"),
            (r"printf '\xff\xfea\x00\n\x00b\x00\n\x00' | rg -m1 a", "a\n"),
        ] {
            let run = run_command(line, None, Some(20_000)).await.unwrap();
            assert_eq!(run.stdout, want, "{line}: {}", run.stderr);
        }
    }

    /// `awk` takes each line as it comes, wherever it stands and however its input is named.
    #[tokio::test]
    async fn awk_works_on_an_input_that_goes_on() {
        let slow = "while true; do echo READY; sleep 0.02; done";
        let ready = "awk '/READY/{print; exit}'";
        let bytes = |text: &str, program: &str| {
            format!("while true; do printf '{text}'; sleep 0.02; done | awk '{program}'")
        };
        for (line, want) in [
            (format!("{slow} | {ready}"), "READY\n"),
            (format!("{slow} | {ready} >/dev/null"), ""),
            (format!("f=-; {slow} | {ready} \"$f\""), "READY\n"),
            (format!("f=; {slow} | {ready} \"$f\""), "READY\n"),
            (format!("{slow} | (read first; {ready})"), "READY\n"),
            (format!("ready() {{ {ready}; }}; {slow} | ready"), "READY\n"),
            (format!("{slow} | awk '{{print}}' | head -1"), "READY\n"),
            (format!("{slow} | awk '{{print; exit}} END{{print NR}}'"), "READY\n1\n"),
            ("yes | awk '{print NR}' | head -3".into(), "1\n2\n3\n"),
            ("yes | awk 'NR==70000{print NR; exit}'".into(), "70000\n"),
            // A record ends where the program says so, and is taken as soon as it does.
            (bytes(r"READY\0", r#"BEGIN{RS="\0"} /READY/{print NR; exit}"#), "1\n"),
            (bytes("READY;", r#"BEGIN{RS=";"} /READY/{print NR; exit}"#), "1\n"),
            (bytes("a|READY|", r#"BEGIN{RS="|"} /READY/{print NR; exit}"#), "2\n"),
            (bytes("a\\nREADY;", r#"NR==1{RS=";"} /READY/{print NR $0; exit}"#), "2READY\n"),
            (bytes("a;READY\\n", r#"BEGIN{RS=";"} NR==1{RS="\n"} /READY/{print NR $0; exit}"#), "2READY\n"),
            // Bytes that are not UTF-8 say nothing about what follows.
            (bytes(r"READY\xff\n", "/READY/{print NR; exit}"), "1\n"),
            (bytes(r"READY\0\n", "/READY/{print NR; exit}"), "1\n"),
            (bytes(r"\xffa\nREADY\n", "/READY/{print NR; exit}"), "2\n"),
        ] {
            let start = std::time::Instant::now();
            let run = run_command(&line, None, Some(20_000)).await.unwrap();
            let stderr = if line.contains(r"\xff") { "" } else { run.stderr.as_str() };
            assert_eq!((run.exit_code, run.stdout.as_str(), stderr), (0, want, ""), "{line}");
            assert!(start.elapsed().as_secs() < 8, "{line}: {:?}", start.elapsed());
        }
        for (line, want) in [
            (r"printf 'a b\nc d' | awk '{print $2}'", "b\nd\n"),
            (r"printf '\n\n' | awk 'END{print NR}'", "2\n"),
            (r"printf '' | awk 'END{print NR}'", "0\n"),
            (r#"printf 'a;b\nc;d\n' | awk 'BEGIN{RS=";"} {printf "%s:%s,", NR, $0}'"#, "1:a,2:b\nc,3:d\n,"),
            (r"printf '\xef\xbb\xbfa\nb\n' | awk '{print length($0)}'", "2\n1\n"),
            (r"printf '\xff\xfea\x00\n\x00b\x00' | awk '{print NR $0}'", "1a\n2b\n"),
            (r#"printf 'a 1\r\nb 2\r\n' | awk '{print $2 "|"}'"#, "1|\n2|\n"),
            (r"printf 'ok\nx\xff\nend\n' | awk '{n++} END{print n}'", "3\n"),
            ("seq 30000 | awk '{n+=$1} END{print n, NR}'", "450015000 30000\n"),
            // `通` alone could be UTF-8 too. The second half of the character in the last line
            // is a `|`.
            (r"export FASTSH_FALLBACK_ENCODING=gbk; (printf '\xc1\xaa\n'; sleep 0.1; printf '\xcd\xa8\n') | awk '{print length($0) $0}'", "1联\n1通\n"),
            (r"export FASTSH_FALLBACK_ENCODING=gbk; printf '\xcd\xa8a\nb\n\xc1\xaa' | grep -m1 a", "通a\n"),
            (r"export FASTSH_FALLBACK_ENCODING=gbk; (printf '\xcd\xa8a\n'; sleep 0.1; printf '\xc1\xaa\n') | sed 1q", "通a\n"),
            (r"export FASTSH_FALLBACK_ENCODING=utf-16le; (printf '\x3b\x5f\n'; sleep 0.1; printf '\0a\0') | sed 1q", "弻\n"),
            (r#"export FASTSH_FALLBACK_ENCODING=gbk; (printf 'a\x81|'; sleep 0.1; printf 'b|c') | awk 'BEGIN{RS="|"} {print length($0)}'"#, "3\n1\n"),
            // Nine lines could be UTF-8, the last one shows that none is.
            (r"export FASTSH_FALLBACK_ENCODING=gbk; (yes $'\xcd\xa8' | head -9; printf '\xb0\xdc') | awk '/通/{n++} END{print n $0}'", "9败\n"),
            (r"export FASTSH_FALLBACK_ENCODING=gbk; printf '\xcd\xa8\n\xcd\xa8\n\xb0\xdc' | grep -m1 通", "通\n"),
            (r"export FASTSH_FALLBACK_ENCODING=gbk; printf '\xcd\xa8\n\xcd\xa8\n\xb0\xdc' | grep -l '^[^通败]'", ""),
            (r"export FASTSH_FALLBACK_ENCODING=gbk; printf '\xcd\xa8\n\xcd\xa8\n\xb0\xdc' | sed 1q", "通\n"),
            (r"export FASTSH_FALLBACK_ENCODING=gbk; while true; do echo READY; sleep 0.02; done | grep -m1 READY", "READY\n"),
            (r"export FASTSH_FALLBACK_ENCODING=gbk; printf 'host0 \xcd\xa8\nhost1 \xe5\xb4' | grep -m1 host", "host0 通\n"),
            (r"export FASTSH_FALLBACK_ENCODING=utf-16le; printf '\x2a\x0a\x70\x0a\x0a\0e\0' | grep -m1 .", "ਪੰ\n"),
            // A line feed byte is half of a letter here, and the line ends in the second part.
            (r"export FASTSH_FALLBACK_ENCODING=utf-16le; (printf '\x2a\x0a\x70\x0a'; sleep 0.1; printf '\x0a\0e\0') | awk '{print NR $0}'", "1ਪੰ\n2e\n"),
            // The start is UTF-16, the end is not.
            (r"printf '\xff\xfea\0\n\0ready\n' | awk '/ready/{print NR}'", "2\n"),
            (r#"printf '\xff\xfea\0\n\0b\0ready!\n' | awk '/ready/{print "found"}'"#, "found\n"),
        ] {
            let run = run_command(line, None, Some(20_000)).await.unwrap();
            assert_eq!(run.stdout, want, "{line}: {}", run.stderr);
        }
    }

    /// Whoever asks the built-in `awk` for the next record of its input gets the one that follows.
    /// The real `awk`, which runs these without `--root`, loses what it has read ahead.
    #[tokio::test]
    async fn awk_has_one_place_in_its_input() {
        let root = std::env::temp_dir();
        for (program, want) in [
            (r#"BEGIN{getline h < "-"} END{print h, $0, NR}"#, "1 85000 84999\n"),
            (r#"BEGIN{getline h < "/dev/stdin"; close("/dev/stdin")} NR==1{print h, $0}"#, "1 2\n"),
            (r#"{getline x < "-"; if (NR < 3) print $0, x} END{print NR}"#, "1 2\n3 4\n42500\n"),
            (r#"BEGIN{while ((getline x < "-") > 0) n++; print n} {print "none"}"#, "85000\n"),
            (r#"END{print (getline x < "-"), NR}"#, "0 85000\n"),
            (r#"BEGIN{getline x < "-"; print x, close("-"), close("-"); getline; print; exit}"#, "1 0 -1\n2\n"),
        ] {
            let line = format!("seq 85000 | awk '{program}'");
            let run = crate::shell::run_command_with_root(&line, None, Some(20_000), Some(&root))
                .await
                .unwrap();
            assert_eq!((run.exit_code, run.stdout.as_str()), (0, want), "{line}: {}", run.stderr);
        }
    }

    /// What a filter has read when the time is over is not lost.
    #[tokio::test]
    async fn a_timed_out_filter_shows_what_it_has() {
        for (filter, want) in [
            ("grep READY", "READY\n"),
            ("sort", "READY\n"),
            ("cut -c1-3", "REA\n"),
            ("tr R r", "rEADY\n"),
            ("uniq", "READY\n"),
        ] {
            let line = format!("(echo READY; sleep 5) | {filter}");
            let run = run_command(&line, None, Some(900)).await.unwrap();
            let got = (run.exit_code, run.timed_out, run.stdout.as_str());
            assert_eq!(got, (124, true, want), "{line}: {}", run.stderr);
        }
    }

    /// The note that a real program ran is not part of what the command prints.
    #[tokio::test]
    async fn a_real_program_adds_nothing_to_the_output() {
        let run = run_command(r"printf 'a\nb\nc\n' | awk '{n[$1]} END{for (k in n) print k}' 2>&1 | wc -l", None, Some(20_000))
            .await
            .unwrap();
        assert_eq!((run.stdout.trim(), run.stderr.as_str()), ("3", ""));
        assert!(run.hint.unwrap_or_default().contains("ran the real awk"));
    }

    /// `xargs` runs commands that change things, so it needs the whole list.
    #[tokio::test]
    async fn xargs_does_nothing_with_a_list_cut_off_by_the_time_limit() {
        for line in ["(echo a; sleep 5) | xargs echo", "sleep 5 | xargs echo", "(echo a; sleep 5) | xargs -I{} echo {}"] {
            let run = run_command(line, None, Some(700)).await.unwrap();
            assert_eq!((run.exit_code, run.stdout.as_str()), (124, ""), "{line}: {}", run.stderr);
        }
    }

    /// A timeout must also end the built-ins that still hold what they have read.
    #[tokio::test]
    async fn a_timed_out_filter_does_not_go_on_with_its_input() {
        for filter in ["sort", "tail -1", "wc -l", "sort -u | tail -1"] {
            let line = format!("while true; do cat big; sleep 0.02; done | {filter}");
            let dir = std::env::temp_dir().join(format!("fastsh_endless_{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("big"), "y\n".repeat(200_000)).unwrap();
            let start = std::time::Instant::now();
            let cwd = dir.to_string_lossy().into_owned();
            let run = run_command(&line, Some(&cwd), Some(700)).await.unwrap();
            let took = start.elapsed();
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!((run.exit_code, run.timed_out), (124, true), "{line}: {}", run.stderr);
            assert!(!run.stderr.contains("watchdog"), "{line}: {took:?} {}", run.stderr);
        }
    }

    #[tokio::test]
    async fn printf_alone_is_the_same_as_printf_in_a_script() {
        for (line, code, want) in [
            (r"printf '\xff'", 0, &b"\xff"[..]),
            (r"printf 'a\x00\xff\n'", 0, b"a\x00\xff\n"),
            (r"printf 'x\n'", 0, b"x\n"),
        ] {
            for script in [line.to_string(), format!("{line} | cat"), format!("true; {line}")] {
                let run = crate::shell::run_cli_command_with_root(&script, None, None, None).await.unwrap();
                let out = run.raw_stdout_bytes.unwrap_or(run.stdout.into_bytes());
                assert_eq!((run.exit_code, out.as_slice()), (code, want), "{script}");
            }
        }
        for (script, want) in [
            ("x=keep; printf -v x; echo \"$?|$x\"", "2|keep\n"),
            ("x=keep; printf -v x --; echo \"$?|$x\"", "2|keep\n"),
            ("x=keep; printf -v x ''; echo \"$?|$x\"", "0|\n"),
            ("printf -v x %d 3z; echo \"$?|$x\"", "1|3\n"),
            // Bash ends the text at a zero byte, and drops those that a command prints.
            (r"printf -v x 'a\0b'; printf %s $x | wc -c", "1\n"),
            (r"x=$(printf 'a\0b'); printf %s $x | wc -c", "2\n"),
            ("printf -v x hello", ""),
            ("printf -vs '%s' x; echo \"$s\"", "x\n"),
            ("printf -v 1bad '%s' x; echo $?", "2\n"),
            ("printf -v 'a[1]' '%s' x; echo ${a[1]}", "x\n"),
        ] {
            let run = run_command(script, None, None).await.unwrap();
            assert_eq!(run.stdout, want, "{script}: {}", run.stderr);
        }
        for script in ["printf -v", "printf -v x"] {
            let run = run_command(script, None, None).await.unwrap();
            assert_eq!((run.exit_code, run.stdout.as_str()), (2, ""), "{script}");
        }
        // Bytes that are no text do not get lost without a word.
        for script in [r"printf -v x '\xff'; echo $x", r"x=$(printf '\xff'); echo $x"] {
            let run = run_command(script, None, None).await.unwrap();
            assert!(run.stderr.contains("invalid UTF-8"), "{script}: {}", run.stderr);
        }
        let args = |format: &str| [format.to_string(), "1".to_string()];
        assert!(super::has_builtin_gap("printf", &args("%a")));
        assert!(super::has_builtin_gap("printf", &args("%(%Y)T")));
        assert!(!super::has_builtin_gap("printf", &args("%s")));
    }

    #[test]
    fn filters_after_an_endless_producer_are_found_before_the_start() {
        let env = std::collections::HashMap::new();
        let cwd = std::env::temp_dir();
        let issue = |script: &str| {
            let stmts = super::parse_script(script).unwrap();
            let mut check = super::Preflight::new(&env, &cwd);
            check.sequence(&stmts);
            check.issue
        };
        for script in [
            "yes | sed s/y/n/ | head -1",
            "yes | cat | tr y n | head -2",
            "while true; do echo x; sleep 1; done | grep --line-buffered x | head -1",
            "until false; do echo x; done | cut -c1 | head -1",
            "tail -f log | grep x | head -1",
            "{ echo a; yes; } | uniq | head -2",
            "while true; do echo breakfast; done | tr b B | head -1",
            "while true; do echo break; done | tr b B | head -1",
            "for ((;;)); do echo x; done | tr x y | head -1",
            "yes | rg y | head -1",
            "yes | grep -emore",
            "yes | grep -e -q -e y | head -1",
            "yes | grep -e -m1 -e y | head -1",
            "yes | rg -m1 --encoding utf-8 y",
            "yes | { :; tr y n; } | head -1",
            "while true; do for i in 1; do break; done; echo x; done | tr x y | head -1",
            "while true; do (exit); echo x; done | tr x y | head -1",
            "yes | grep -- -m1",
            "yes | (sed s/y/n/) | head -1",
            "yes | { sed s/y/n/ | cat; } | head -1",
            "yes | sed s/y/n/ 2>/dev/null | head -1",
            "head() { cat; }; yes | head | tr y n | head -1",
            "yes | sed 1q >/dev/null",
            "yes | if test -f x; then head -1; else sed 1q; fi",
            "f() { tr y n; }; yes | f | head -1",
            "yes | (read x; cut -c1 | head -1)",
            "tail -f log | jq .a | head -1",
            // An `exit` may never be reached.
            "yes | awk '/STOP/{exit} {print}' | cut -c1 | head -1",
            "yes | { awk '/STOP/{exit}'; cut -c1 | head -1; }",
        ] {
            let found = issue(script).unwrap_or_default();
            assert!(found.contains("never ends"), "{script}: {found}");
        }
        for script in [
            "yes | head -1 | sed s/y/n/",
            "yes | cat | head -2 | grep y",
            "while true; do read x || break; echo $x; done | grep x",
            "while read x; do echo $x; done | grep x",
            "tail -n 5 log | grep x",
            "tail -5 fF.log | grep x",
            "tail -n 5 -- -f | grep x",
            "yes | rg -m1 y",
            "yes | grep -inm 1 y | tr y n",
            "yes | grep -q y",
            "yes | rg --max-count=2 y",
            "for ((;;)); do echo x; if test -f y; then break; fi; done | grep x",
            "while true; do case x in x) exit;; esac; done | grep x",
            "for ((i=0;i<3;i++)); do echo x; done | grep x",
            "echo yes | grep yes",
            "yes | grep -emore y",
            "yes | { echo x; head -2; }",
            "while true; do for i in 1; do break 2; done; done | tr x y",
            "while true; do echo x; break \"1\"; done | tr x y",
            "n=1; while true; do echo x; break \"$n\"; done | tr x y",
            "yes | awk 'BEGIN{print 1}'",
            "yes | awk '/y/{print; exit}' >/dev/null",
            "tail -n0 -F log | awk '{print $1}' | head -1",
            "yes | (read x; awk '/y/{print; exit}')",
            "yes | if test -f x; then head -1; else head -2; fi",
        ] {
            assert_eq!(issue(script), None, "{script}");
        }
    }

    /// How much of its input a command leaves to the next one is up to the real programs.
    #[test]
    fn commands_that_share_an_input_run_in_the_real_shell() {
        let env = std::collections::HashMap::new();
        let cwd = std::env::temp_dir();
        let issue = |script: &str, has_input: bool| {
            let stmts = super::parse_script(script).unwrap();
            let mut check = super::Preflight::new(&env, &cwd);
            check.sequence(&stmts);
            if has_input {
                check.shared_input(&stmts, false);
            }
            check.issue
        };
        for script in [
            "echo a | { head -1; cat; }",
            "echo a | { sed 1q; cat; }",
            "echo a | (LC_ALL=C grep -m1 a && tail -1)",
            "echo a | while read x; do head -1; done",
            "echo a | { head -1; python x.py; }",
            "echo a | if grep -q a; then cat; fi",
            "{ sed 1q; cat; } < f",
            "{ grep -q a; cat; } < f",
            "{ awk '{print; exit}'; cat; } < f",
            "while read x; do sed 1q; done < f",
            // On one of the ways through, two commands read.
            "echo a | { if test -f x; then head -1; fi; cat; }",
            "echo a | { case $x in a) head -1;; esac; cat; }",
            "echo a | (if test -f x; then head -1; exit; fi; cat) | cat; echo a | { head -1 || true; cat; }",
            "echo a | { for i in 1 2; do head -1; done; }",
            "echo a | { while true; do head -1; test -f x && break; done; }",
            "echo a | { (head -1; exit); cat; }",
            "echo a | { head -1 >/dev/null; cat; }",
            "echo a | { head -1; tee f >/dev/null; }",
            "f() { head -1; }; echo a | { f; cat; }",
            "f() { head -1; cat; }; echo a | f",
            "echo a | { awk '{print; exit}' v=1; cat; }",
            "echo a | { awk 'BEGIN{getline; print}'; cat; }",
        ] {
            let found = issue(script, false).unwrap_or_default();
            assert!(found.contains("sharing its input"), "{script}: {found}");
        }
        for script in [
            "echo a | { head -1; echo b; }",
            "echo a | (head -1; cat >/dev/null)",
            "echo a | if test -f x; then head -1; else cat; fi",
            "echo a | case $x in a) head -1;; *) wc -l;; esac",
            "echo a | { if test -f x; then head -1; exit; fi; cat; }",
            "echo a | { while true; do head -1; break; done; }",
            "echo a | for i in only; do head -1; done",
            "echo a | { head -n0; tail -n 0; head -c0; cat; }",
            "echo a | { head -1; awk 'BEGIN{print 1; exit}'; }",
            "echo a | { awk '/exit/{print \"getline\"}'; wc -l; }",
            "echo a | { awk '{n++} END{exit n>9}'; wc -l; }",
            "f() { echo x; }; echo a | { head -1; f; }",
            "echo a | { cat; head -1; }",
            "echo a | { sed 1d; cat; }",
            "echo a | { read x; cat; }",
            "echo a | { head -1 f; cat; }",
            "echo a | while read f; do grep -q a \"$f\" && echo $f; done",
            "echo a | while read f; do echo $f | head -1; done",
            "echo a | { head -1 | tail -1; }",
            "{ head -1; cat; } < f",
            "{ head -1 < f; cat; } < g",
            "for f in *; do head -1 $f; done",
            "head -1; cat",
        ] {
            assert_eq!(issue(script, false), None, "{script}");
        }
        assert!(issue("head -1; cat", true).is_some());
        assert_eq!(issue("head -1; echo b", true), None);
    }

    /// Only a command that reads its input may take it away from the next one.
    #[tokio::test]
    async fn a_command_that_reads_nothing_leaves_the_input_to_the_next_one() {
        let dir = std::env::temp_dir().join(format!("fastsh_leaves_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), "1\n2\n").unwrap();
        std::fs::write(dir.join("empty.awk"), "BEGIN {n = 1}\n").unwrap();
        std::fs::write(dir.join("big"), "foo bar baz\n".repeat(60_000)).unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        for (line, want) in [
            ("cat big | (awk -f empty.awk; wc -l)", "60000\n"),
            ("(p=empty.awk; awk -f $p; cat) < f", "1\n2\n"),
            ("(p=empty.awk; awk -f $p; cat) << E\n1\n2\nE", "1\n2\n"),
            ("cat f | head -c0 -n1", "1\n"),
            ("cat f | tail -c0 -n1", "2\n"),
            ("opts='-c 0'; cat f | head $opts -n 1 | wc -l", "1\n"),
            ("cat f | head -n0 -c1", "1"),
        ] {
            let run = run_command(line, Some(&cwd), Some(20_000)).await.unwrap();
            assert_eq!(run.stdout, want, "{line}: {}", run.stderr);
        }
        for command in [
            "awk 'BEGIN{printf \"\"}'",
            "awk 'BEGIN{while ((getline l < \"f\") > 0) n++}'",
            "awk 'BEGIN{exit}'",
            "awk 'function g(x){return x} BEGIN{g(1)}'",
            "awk '{n++}' f",
            "head -n0",
            "head -0",
            "tail -n 0",
            "tail -c0",
            "head -n1 -c0",
            // Only running it shows that this program reads nothing.
            "awk -f empty.awk",
            "x=empty.awk; awk -f $x",
        ] {
            let line = format!("printf 'a\\nb\\n' | ({command}; cat)");
            let run = run_command(&line, Some(&cwd), Some(20_000)).await.unwrap();
            assert_eq!(run.stdout, "a\nb\n", "{line}: {}", run.stderr);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `"$unset"` is a missing file, never the folder that the script is in.
    #[tokio::test]
    async fn an_empty_name_is_no_file() {
        let dir = std::env::temp_dir().join(format!("fastsh_empty_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), "foo\n").unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        for (command, code) in [
            ("wc -l", 1), ("wc", 1), ("cat", 1), ("head -1", 1), ("tail -1", 1), ("sort", 2),
            ("sed s/f/g/", 2), ("sed -i s/f/g/", 2), ("grep foo", 2), ("grep -q foo", 2),
            ("grep -r foo", 2), ("rg foo", 2), ("rg --files", 2), ("find", 1), ("ls", 2),
            ("ls -la", 2), ("stat", 1), ("du -s", 1), ("realpath", 1), ("test -e", 1),
            ("test -d", 1), ("test -x", 1), ("[[ -d \"\" ]] ||  test -r", 1), ("cd", 1),
            ("rm -r", 1), ("cp f", 1), ("mv f", 1), ("mkdir", 1), ("rmdir", 1),
        ] {
            let line = format!("{command} \"$unset\" 2>/dev/null; echo $?");
            let run = run_command(&line, Some(&cwd), Some(20_000)).await.unwrap();
            assert_eq!(run.stdout, format!("{code}\n"), "{line}: {}", run.stderr);
            assert_eq!(std::fs::read(dir.join("f")).unwrap(), b"foo\n", "{line}");
        }
        for (line, want) in [
            ("f=$(grep -m1 zz f); wc -l \"$f\" 2>/dev/null | awk '{print $1}'", ""),
            ("cat f \"\" f 2>/dev/null", "foo\nfoo\n"),
            ("awk 1 f \"\"", "foo\n"),
            ("grep foo f \"\" 2>/dev/null", "f:foo\n"),
        ] {
            let run = run_command(line, Some(&cwd), Some(20_000)).await.unwrap();
            assert_eq!(run.stdout, want, "{line}: {}", run.stderr);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn review_line_numbers_and_printf_opt_out() {
        let dir = std::env::temp_dir().join(format!("fastsh_review_c_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), "a a\n").unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        for (script, want) in [
            // No line numbers in a file, however far out the redirect stands.
            ("{ rg a f | head -1; } > red; cat red", "a a\n"),
            ("( rg a f | tail -1 ) > red; cat red", "a a\n"),
            ("g() { rg a f | head -1; }; g > red; cat red", "a a\n"),
            // Nor for a function that only shares the name of `head`.
            ("head() { wc -c; }; rg a f | head", "4\n"),
            ("rg a f | head -1", "1:a a\n"),
            ("printf '\\xff' | wc -c", "1\n"),
            ("printf '%10000s' x | wc -c", "10000\n"),
            ("printf '%d\\n' xx | cat; echo ${PIPESTATUS[*]}", "0\n1 0\n"),
            ("printf -v v '%d' 010; echo $v", "8\n"),
            ("printf -v v '%d' x; echo \"$v $?\"", "0 1\n"),
        ] {
            let run = run_command(script, Some(&cwd), Some(20_000)).await.unwrap();
            assert_eq!(run.stdout, want, "{script}: {}", run.stderr);
        }
        // The setting in front of a command counts for that command: a program runs, if any.
        let line = "FASTSH_NO_BUILTIN=printf printf x";
        let run = run_command(line, Some(&cwd), Some(20_000)).await.unwrap();
        assert!(run.used_external || run.exit_code == 127, "{}", run.stderr);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn qa_r2_expansion_order_redirects_stdin_stderr_arrays_env_and_diff_regressions() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_qa_r2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // R2-P0-1: Word/arith/procsub expansion and validation happen BEFORE output redirect truncation.
        let orig = base.join("orig");
        std::fs::write(&orig, b"KEEP\n").unwrap();
        let r_self = run_command(
            "for i in 1; do echo \"$(cat orig)\" > orig; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_self.exit_code, 0);
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

        let r_arith = run_command(
            "for i in 1; do echo \"$((1/0))\" > orig; done",
            Some(&cwd),
            Some(5_000),
        )
        .await;
        assert!(
            !r_arith.as_ref().is_ok_and(|o| o.exit_code == 0),
            "division by zero must fail: {r_arith:?}"
        );
        assert_eq!(
            std::fs::read(&orig).unwrap(),
            b"KEEP\n",
            "arithmetic error must not truncate > orig"
        );

        // Under `--root` no other shell may take over, so the unsupported consumer is refused.
        let r_bad_ps = crate::shell::run_command_with_root(
            "for i in 1; do cat <(echo hi) > orig; done",
            Some(&cwd),
            Some(5_000),
            Some(&base),
        )
        .await;
        assert!(
            !r_bad_ps.as_ref().is_ok_and(|o| o.exit_code == 0),
            "rejected <(...) consumer must fail: {r_bad_ps:?}"
        );
        assert_eq!(
            std::fs::read(&orig).unwrap(),
            b"KEEP\n",
            "rejected <(...) consumer must not truncate > orig"
        );

        // R2-P1-2: Named file readers leave pipeline stdin intact for subsequent cat / read.
        std::fs::write(base.join("fixture"), b"FILE\n").unwrap();
        let r_pipe_cat = run_command(
            "for i in 1; do echo hi; done | { cat fixture; cat; }",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_pipe_cat.exit_code, 0);
        assert_eq!(
            r_pipe_cat.stdout.lines().collect::<Vec<_>>(),
            vec!["FILE", "hi"]
        );

        let r_pipe_read = run_command(
            "for i in 1; do echo hi; done | { cat fixture; read x; echo \"$x\"; }",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_pipe_read.exit_code, 0);
        assert_eq!(
            r_pipe_read.stdout.lines().collect::<Vec<_>>(),
            vec!["FILE", "hi"]
        );

        // R2-P1-3: Command substitution preserves stderr diagnostics.
        let r_sub_err = run_command(
            "for i in 1; do echo \"$(cat definitely_missing_r2_file)\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert!(
            !r_sub_err.stderr.trim().is_empty(),
            "command substitution stderr must not be dropped"
        );

        // R2-P2-1: `cat <orig >orig` opens input at redirect time and reads after truncation -> 0 B.
        std::fs::write(&orig, b"KEEP\n").unwrap();
        let r_trunc = run_command(
            "for i in 1; do cat <orig >orig; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_trunc.exit_code, 0);
        assert_eq!(std::fs::read(&orig).unwrap(), b"");

        // R2-P2-2: Redirect errors route through earlier `2>err`.
        let err_file = base.join("err_out");
        let r_rerr = run_command(
            "for i in 1; do echo hi 2>err_out >missing_dir/out; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_ne!(r_rerr.exit_code, 0);
        assert!(
            r_rerr.stderr.trim().is_empty(),
            "redirect error should route to err_out, not MCP stderr: {:?}",
            r_rerr.stderr
        );
        assert!(
            !std::fs::read_to_string(&err_file).unwrap().trim().is_empty(),
            "err_out must receive the redirect failure diagnostic"
        );

        // R2-P2-3: Function definition with trailing redirect applies at invocation, not definition.
        let fn_target = base.join("fn_def_target");
        let r_fndef_only = run_command(
            "f() { echo FW; } > fn_def_target",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_fndef_only.exit_code, 0);
        assert!(!fn_target.exists(), "function redirect must not execute at definition time");
        let r_fndef_call = run_command(
            "f() { echo FW; } > fn_def_target; f",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_fndef_call.exit_code, 0);
        assert_eq!(std::fs::read(&fn_target).unwrap(), b"FW\n");

        // R2-P2-4: Multi-digit fd redirect `12>orig` rejected consistently with `3>`.
        std::fs::write(&orig, b"KEEP\n").unwrap();
        let r_fd12 = crate::shell::run_command_with_root(
            "for i in 1; do echo 12>orig; done",
            Some(&cwd),
            Some(5_000),
            Some(std::path::Path::new(&cwd)),
        )
        .await;
        assert!(
            !r_fd12.as_ref().is_ok_and(|o| o.exit_code == 0),
            "unsupported 12> redirect must fail: {r_fd12:?}"
        );
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

        // R2-P2-5: Scalar/array interop preserves index 0 and occupied elements.
        let r_arr1 = run_command(
            "a=(one two); a=wow; echo \"${a[@]}|${#a[@]}\"",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_arr1.exit_code, 0);
        assert_eq!(r_arr1.stdout.trim(), "wow two|2");

        let r_arr2 = run_command(
            "b=foo; b[3]=bar; echo \"${b[@]}|${#b[@]}|$b|${b[3]}\"",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_arr2.exit_code, 0);
        assert_eq!(r_arr2.stdout.trim(), "foo bar|2|foo|bar");

        // R2-P2-6: Unexported lowercase local never overwrites exported uppercase env var.
        let r_env = run_command(
            "for i in 1; do export XYZ=one; xyz=two; echo \"$XYZ $xyz\"; python -c \"import os; print(os.environ.get('XYZ'))\"; done",
            Some(&cwd),
            Some(10_000),
        )
        .await
        .unwrap();
        assert_eq!(r_env.exit_code, 0);
        assert_eq!(
            r_env.stdout.lines().collect::<Vec<_>>(),
            vec!["one two", "one"]
        );

        // R2-P2-7: Real file named `__FASTSH_PROCSUB_0__` never collides with virtual proc-sub operand.
        std::fs::write(base.join("__FASTSH_PROCSUB_0__"), b"Y\n").unwrap();
        let r_sent = run_command(
            "diff <(echo X) __FASTSH_PROCSUB_0__",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_sent.exit_code, 1);
        assert!(r_sent.stdout.contains("-X") && r_sent.stdout.contains("+Y"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn qa_r3_assignments_streaming_16mib_stdin_parsed_flags_stderr_and_diff_regressions() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_qa_r3_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // R3-P0-3: Assignment-only words apply left-to-right before expanding later words & redirects.
        let orig = base.join("orig");
        let out = base.join("out");
        std::fs::write(&orig, b"KEEP\n").unwrap();
        let r_asgn1 = run_command(
            "for i in 1; do x=orig; x=out y=$x; echo ok >\"$y\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_asgn1.exit_code, 0);
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");
        assert_eq!(std::fs::read(&out).unwrap(), b"ok\n");

        let _ = std::fs::remove_file(&out);
        let r_asgn2 = run_command(
            "for i in 1; do x=orig; x=out >\"$x\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_asgn2.exit_code, 0);
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");
        assert!(out.exists());

        // Command-prefix assignments expand left-to-right in a temporary command scope (matching Bash)
        // while keeping the parent shell variable intact.
        let r_prefix = run_command(
            "for i in 1; do x=orig; x=out y=$x python -c \"import os; print(os.environ['x'], os.environ['y'])\"; echo \"$x\"; done",
            Some(&cwd),
            Some(10_000),
        )
        .await
        .unwrap();
        assert_eq!(r_prefix.exit_code, 0);
        assert_eq!(
            r_prefix.stdout.lines().collect::<Vec<_>>(),
            vec!["out out", "orig"]
        );

        // R3-P0-4: Redirected `<big` streams past 16 MiB without silent truncation.
        let big = base.join("big");
        let copy = base.join("copy");
        let big_len = 16 * 1024 * 1024 + 1;
        std::fs::write(&big, vec![b'A'; big_len]).unwrap();
        let r_copy = run_command(
            "for i in 1; do cat <big >copy; done",
            Some(&cwd),
            Some(15_000),
        )
        .await
        .unwrap();
        assert_eq!(r_copy.exit_code, 0);
        assert_eq!(
            std::fs::metadata(&copy).unwrap().len() as usize,
            big_len,
            "cat <big >copy must not truncate at 16 MiB"
        );
        let r_wc = run_command("for i in 1; do wc -c <big; done", Some(&cwd), Some(15_000))
            .await
            .unwrap();
        assert_eq!(r_wc.exit_code, 0);
        assert_eq!(r_wc.stdout.trim(), big_len.to_string());
        let r_py_big = run_command(
            "for i in 1; do python -c \"import sys; print(len(sys.stdin.buffer.read()))\" <big; done",
            Some(&cwd),
            Some(15_000),
        )
        .await
        .unwrap();
        assert_eq!(r_py_big.exit_code, 0);
        assert_eq!(r_py_big.stdout.trim(), big_len.to_string());
        let _ = std::fs::remove_file(&big);
        let _ = std::fs::remove_file(&copy);

        // R3-P1-1: Built-in stdin detection uses authoritative PosixArgParser specs.
        std::fs::write(base.join("fixture"), b"HI_FILE\n").unwrap();
        let r_rg = run_command(
            "for i in 1; do echo HI_PIPE; done | { rg --encoding utf-8 HI; echo AFTER; cat; }",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_rg.exit_code, 0);
        assert_eq!(
            r_rg.stdout.lines().collect::<Vec<_>>(),
            vec!["HI_PIPE", "AFTER"]
        );

        let r_grep = run_command(
            "for i in 1; do echo HI_PIPE; done | { grep -ieHI fixture; echo AFTER; cat; }",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_grep.exit_code, 0);
        assert_eq!(
            r_grep.stdout.lines().collect::<Vec<_>>(),
            vec!["HI_FILE", "AFTER", "HI_PIPE"]
        );

        // R3-P1-2: Assignment-only command preserves last command substitution exit status.
        let r_stat = run_command(
            "for i in 1; do x=$(false) >out && echo wrong; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_stat.exit_code, 1);
        assert!(r_stat.stdout.trim().is_empty(), "got: {:?}", r_stat.stdout);

        let r_stat_ok = run_command(
            "for i in 1; do false; x=ok && echo right; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_stat_ok.exit_code, 0);
        assert_eq!(r_stat_ok.stdout.trim(), "right");

        // R3-P2-1: Expansion errors in redirect targets route through earlier `2>err`.
        let err_exp = base.join("err_exp");
        let r_rexp = run_command(
            "for i in 1; do echo hi 2>err_exp >\"$((1/0))\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_ne!(r_rexp.exit_code, 0);
        assert!(
            r_rexp.stderr.trim().is_empty(),
            "redirect expansion error should route to err_exp, got: {:?}",
            r_rexp.stderr
        );
        assert!(
            std::fs::read_to_string(&err_exp)
                .unwrap()
                .contains("division by zero"),
            "err_exp must receive division by zero diagnostic"
        );

        // R3-P2-2: Buffered stderr prior to a runtime error inside `<(...)` or `"$(...)"` is preserved.
        let r_ps_err = run_command(
            "diff <(cat missing_r3_a; echo \"$((1/0))\") <(echo x)",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_ne!(r_ps_err.exit_code, 0);
        assert!(
            r_ps_err.stderr.contains("missing_r3_a") && r_ps_err.stderr.contains("division by zero"),
            "proc-sub error path lost earlier stderr: {:?}",
            r_ps_err.stderr
        );

        let r_cs_err = run_command(
            "for i in 1; do echo \"$(cat missing_r3_b; echo \"$((1/0))\")\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_cs_err.exit_code, 0, "the status of the outer echo, as in Bash");
        assert!(
            r_cs_err.stderr.contains("missing_r3_b") && r_cs_err.stderr.contains("division by zero"),
            "cmd-subst error path lost earlier stderr: {:?}",
            r_cs_err.stderr
        );

        // R3-P2-3: Indexed assignment on inherited env var seeds index 0 from inherited scalar.
        let mut custom_env = crate::runner_win::cached_process_env();
        custom_env.insert(
            std::ffi::OsString::from("R3VAR"),
            std::ffi::OsString::from("inherited"),
        );
        let base_c = base.clone();
        let r_inh = tokio::task::spawn_blocking(move || {
            super::run_compound_plan_sync(
                "R3VAR[3]=bar; echo \"${R3VAR[@]}\"",
                base_c.clone(),
                custom_env,
                Some(base_c),
                Vec::new(),
                Some(5_000),
                std::sync::Arc::new(crate::shell::ExecStats::default()),
                None,
                std::time::Instant::now(),
                false,
                None,
                false,
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(r_inh.exit_code, 0);
        assert_eq!(r_inh.stdout.trim(), "inherited bar");

        // R3-P2-4: Prefix assignments before `diff <(...)` are allowed.
        let r_lang = run_command("LANG=C diff <(echo X) <(echo X)", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_lang.exit_code, 0);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn qa_r4_file_io_errors_self_append_fatal_redir_empty_cmd_shared_stdin_and_overflow_stderr()
    {
        let base = std::env::temp_dir().join(format!("fastsh_v2_qa_r4_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // R4-P0-1: Windows byte-range lock on `<big` propagates read error (never looks like EOF)
        // across `cat`, `wc`, `python`, and `read`.
        let locked_file = base.join("locked_big");
        std::fs::write(&locked_file, vec![b'B'; 196_608]).unwrap();
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                LockFileEx, UnlockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
            };
            use windows_sys::Win32::System::IO::OVERLAPPED;

            let lock_fh = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&locked_file)
                .unwrap();
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.Anonymous.Anonymous.Offset = 131_072;
            let locked = unsafe {
                LockFileEx(
                    lock_fh.as_raw_handle() as _,
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    1,
                    0,
                    &mut ov,
                )
            };
            assert_ne!(locked, 0, "LockFileEx failed");

            let r_cat_lock = run_command(
                "for i in 1; do cat <locked_big >copy_lock && echo success; done",
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_ne!(r_cat_lock.exit_code, 0, "locked cat must fail");
            assert!(
                !r_cat_lock.stdout.contains("success"),
                "&& must not run after locked read error: {:?}",
                r_cat_lock.stdout
            );
            assert!(!r_cat_lock.stderr.trim().is_empty());

            let r_wc_lock = run_command(
                "for i in 1; do wc -c <locked_big && echo success; done",
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_ne!(r_wc_lock.exit_code, 0, "locked wc must fail");
            assert!(!r_wc_lock.stdout.contains("success"));

            let r_py_lock = run_command(
                "for i in 1; do python -c \"import sys; print(len(sys.stdin.buffer.read()))\" <locked_big && echo success; done",
                Some(&cwd),
                Some(10_000),
            )
            .await
            .unwrap();
            assert_ne!(r_py_lock.exit_code, 0, "locked python stdin must fail");
            assert!(!r_py_lock.stdout.contains("success"));

            let r_read_lock = run_command(
                "for i in 1; do read x <locked_big && echo success; done",
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_ne!(r_read_lock.exit_code, 0, "locked read must fail");
            assert!(!r_read_lock.stdout.contains("success"));
            assert!(!r_read_lock.stderr.trim().is_empty());

            let _ = unsafe { UnlockFileEx(lock_fh.as_raw_handle() as _, 0, 1, 0, &mut ov) };
        }
        // Unlocked copy succeeds completely.
        let r_cat_ok = run_command(
            "for i in 1; do cat <locked_big >copy_ok && echo success; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_cat_ok.exit_code, 0);
        assert_eq!(r_cat_ok.stdout.trim(), "success");
        assert_eq!(std::fs::metadata(base.join("copy_ok")).unwrap().len(), 196_608);

        // R4-P0-2: `cat <data >>data` and `cat data >>data` reject identical file identity without modifying data.
        let self_app = base.join("self_app");
        std::fs::write(&self_app, b"KEEP_SELF\n").unwrap();
        let r_app = run_command(
            "for i in 1; do cat <self_app >>self_app; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_ne!(r_app.exit_code, 0);
        assert!(r_app.stderr.contains("input file is output file"));
        assert_eq!(std::fs::read(&self_app).unwrap(), b"KEEP_SELF\n");

        let r_app_named = run_command(
            "for i in 1; do cat self_app >>self_app; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_ne!(r_app_named.exit_code, 0);
        assert!(r_app_named.stderr.contains("input file is output file"));
        assert_eq!(std::fs::read(&self_app).unwrap(), b"KEEP_SELF\n");

        // R4-P0-3: Fatal redirect target expansion stops both `;` and `||` while routing error to fd 2.
        let orig = base.join("orig");
        let err_f = base.join("err_fatal");
        std::fs::write(&orig, b"KEEP\n").unwrap();
        let r_f1 = run_command(
            "for i in 1; do echo hi 2>err_fatal >\"$((1/0))\"; echo yes >orig; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_ne!(r_f1.exit_code, 0);
        assert!(r_f1.stderr.trim().is_empty());
        assert!(std::fs::read_to_string(&err_f).unwrap().contains("division by zero"));
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

        let r_f2 = run_command(
            "for i in 1; do echo hi 2>err_fatal >\"$((1/0))\" || echo yes >orig; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_ne!(r_f2.exit_code, 0);
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

        // R4-P0-4: Empty-expanding command words apply prefix assignments before redirects.
        std::fs::write(&orig, b"KEEP\n").unwrap();
        let out_e = base.join("out_empty");
        let r_e1 = run_command(
            "for i in 1; do x=orig; x=out_empty $(true) >\"$x\"; echo \"$x\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_e1.exit_code, 0);
        assert_eq!(r_e1.stdout.trim(), "out_empty");
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");
        assert!(out_e.exists());

        let _ = std::fs::remove_file(&out_e);
        let r_e2 = run_command(
            "for i in 1; do e=\"\"; x=orig; x=out_empty $e >\"$x\"; echo \"$x\"; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_e2.exit_code, 0);
        assert_eq!(r_e2.stdout.trim(), "out_empty");
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");
        assert!(out_e.exists());

        // R4-P1-1: Redirect target substitutions preserve last command substitution status.
        let r_s1 = run_command(
            "for i in 1; do x=ok >\"$(echo out_s; false)\" && echo wrong; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_s1.exit_code, 1);
        assert!(r_s1.stdout.trim().is_empty());

        let r_s2 = run_command(
            "for i in 1; do x=$(false) >\"$(echo out_s; true)\" && echo correct; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_s2.exit_code, 0);
        assert_eq!(r_s2.stdout.trim(), "correct");

        let r_s3 = run_command(
            "for i in 1; do >\"$(echo out_s; false)\" && echo wrong; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_s3.exit_code, 1);
        assert!(r_s3.stdout.trim().is_empty());

        // R4-P1-2: Shared `<file` preserves unread bytes across `{ head -n 1; cat; }` and `{ echo hello | cat; cat; }`.
        let three = base.join("three");
        std::fs::write(&three, b"L1\nL2\nL3\n").unwrap();
        let r_sh1 = run_command(
            "for i in 1; do { head -n 1; cat; } <three >copy_three; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_sh1.exit_code, 0);
        assert_eq!(std::fs::read(base.join("copy_three")).unwrap(), b"L1\nL2\nL3\n");

        let r_sh2 = run_command(
            "for i in 1; do { echo hello | cat; cat; } <three; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_sh2.exit_code, 0);
        assert_eq!(
            r_sh2.stdout.lines().collect::<Vec<_>>(),
            vec!["hello", "L1", "L2", "L3"]
        );

        // R4-P1-3: `read x <huge_no_newline` cancels promptly at 100 ms timeout with O(N) scan.
        let huge_line = base.join("huge_line");
        std::fs::write(&huge_line, vec![b'X'; 32 * 1024 * 1024]).unwrap();
        let t0 = std::time::Instant::now();
        let r_rl = run_command(
            "for i in 1; do read x <huge_line; echo ok; done",
            Some(&cwd),
            Some(100),
        )
        .await
        .unwrap();
        let dt_ms = t0.elapsed().as_millis();
        let _ = std::fs::remove_file(&huge_line);
        assert!(
            dt_ms < 600,
            "32 MiB single-line read must scan O(N) and cancel promptly (took {dt_ms}ms, exit={})",
            r_rl.exit_code
        );

        // R4-P2-1: Producer stderr is forwarded even when another byte triggers 2 MiB overflow.
        let big_ov = base.join("big_ov");
        std::fs::write(&big_ov, vec![b'Z'; 2 * 1024 * 1024 + 1]).unwrap();
        let r_ov_err = run_command(
            "diff <(cat missing_r4_ov; cat big_ov) <(echo x)",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        let _ = std::fs::remove_file(&big_ov);
        assert_eq!(r_ov_err.exit_code, 2);
        assert!(
            r_ov_err.stderr.contains("missing_r4_ov") && r_ov_err.stderr.contains("exceeded"),
            "overflow must still forward earlier producer stderr: {:?}",
            r_ov_err.stderr
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn qa_r5_plain_and_wrapped_parity_write_errors_self_append_and_pipeline_read_rewind() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_qa_r5_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();
        let orig = base.join("orig");

        // R5-P0-1 & R5-P0-2: Locked output file fails immediately in plain `cat`, named `cat`,
        // and grouped `{ cat <src && echo yes >orig; } >dst` / `{ cat <src >&2 && echo yes >orig; } 2>dst`.
        let src = base.join("src");
        let dst = base.join("dst");
        std::fs::write(&src, vec![b'S'; 196_608]).unwrap();
        std::fs::write(&dst, b"").unwrap();
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{LockFileEx, UnlockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
            let lock_fh = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&dst)
                .unwrap();
            let mut ov: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.Anonymous.Anonymous.Offset = 65_536;
            let locked = unsafe {
                LockFileEx(
                    lock_fh.as_raw_handle() as _,
                    LOCKFILE_EXCLUSIVE_LOCK,
                    0,
                    1,
                    0,
                    &mut ov,
                )
            };
            assert_ne!(locked, 0, "LockFileEx on dst failed");

            std::fs::write(&orig, b"KEEP\n").unwrap();
            let r_plain_cat = run_command(
                "cat <src >dst && echo yes >orig",
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_ne!(r_plain_cat.exit_code, 0, "plain cat <src >dst must fail on locked dst");
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

            let r_named_cat = run_command(
                "cat src >dst && echo yes >orig",
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_ne!(r_named_cat.exit_code, 0, "plain cat src >dst must fail on locked dst");
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

            let r_grp = run_command(
                "for i in 1; do { cat <src && echo yes >orig; } >dst; done",
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_ne!(r_grp.exit_code, 0, "group cat must fail before && on locked dst");
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

            let r_grp2 = run_command(
                "for i in 1; do { cat <src >&2 && echo yes >orig; } 2>dst; done",
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_ne!(r_grp2.exit_code, 0, "group cat >&2 must fail before && on locked dst");
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

            unsafe {
                UnlockFileEx(lock_fh.as_raw_handle() as _, 0, 1, 0, &mut ov);
            }
        }
        let r_unlk = run_command("cat <src >dst && echo success", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_unlk.exit_code, 0);
        assert_eq!(r_unlk.stdout.trim(), "success");
        assert_eq!(std::fs::metadata(&dst).unwrap().len(), 196_608);

        // R5-P0-3: Self-append rejected across plain, hard-link, pipeline final stage, and `>&2` + `2>>same`.
        let data = base.join("data");
        let same = base.join("same");
        let payload = vec![b'A'; 4 * 1024 * 1024];
        std::fs::write(&data, &payload).unwrap();
        std::fs::hard_link(&data, &same).unwrap();
        for cmd in [
            "cat <data >>data",
            "cat data >>same",
            "for i in 1; do { echo x | cat <data; } >>same; done",
            "for i in 1; do { cat <data >&2; } 2>>same; done",
        ] {
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 1, "cmd={cmd} must reject self-append");
            let sz = std::fs::metadata(&data).unwrap().len();
            assert!(
                sz <= payload.len() as u64 + 64,
                "cmd={cmd} must not grow file past tiny diagnostic (size={sz})"
            );
            // Reset payload between checks so stderr diagnostic doesn't accumulate
            std::fs::write(&data, &payload).unwrap();
        }
        let _ = std::fs::remove_file(&same);
        let _ = std::fs::remove_file(&data);

        // R5-P0-4: Plain empty command words apply assignments before redirects.
        let out_p = base.join("out");
        for cmd in [
            r#"x=orig; x=out $(true) >"$x"; echo "$x""#,
            r#"e=""; x=orig; x=out $e >"$x"; echo "$x""#,
        ] {
            std::fs::write(&orig, b"KEEP\n").unwrap();
            let _ = std::fs::remove_file(&out_p);
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(r.stdout.trim(), "out", "cmd={cmd}");
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n", "cmd={cmd}");
            assert!(out_p.exists(), "cmd={cmd} must create out");
        }

        // R5-P0-5: Plain command prefixes see earlier prefix value in temp scope; parent retains orig.
        std::fs::write(&orig, b"KEEP\n").unwrap();
        let _ = std::fs::remove_file(&out_p);
        let r_p5 = run_command(
            r#"x=orig; x=out y=$x python -c "import os; open(os.getenv('y'),'w').write('hello')"; echo "$x""#,
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_p5.exit_code, 0, "stderr={}", r_p5.stderr);
        assert_eq!(r_p5.stdout.trim(), "orig");
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");
        assert_eq!(std::fs::read(&out_p).unwrap(), b"hello");

        // R5-P1-1: Pipeline `read` rewinds unread bytes on drop across 3-line and 64 KiB boundary sizes.
        let three = base.join("three");
        std::fs::write(&three, b"L1\nL2\nL3\n").unwrap();
        let r_pr0 = run_command(
            "for i in 1; do { read x | cat; cat; } <three >copy_pr; done",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_pr0.exit_code, 0);
        assert_eq!(std::fs::read(base.join("copy_pr")).unwrap(), b"L2\nL3\n");
        let suffix = vec![b'Z'; 80_006];
        for l1_len in [65_535usize, 65_536, 65_537] {
            let mut content = vec![b'A'; l1_len - 1];
            content.push(b'\n');
            content.extend_from_slice(&suffix);
            let f_b = base.join("boundary");
            std::fs::write(&f_b, &content).unwrap();
            let r_b = run_command(
                "for i in 1; do { read x | cat; cat; } <boundary >copy_b; done",
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_eq!(r_b.exit_code, 0, "l1_len={l1_len}");
            assert_eq!(
                std::fs::read(base.join("copy_b")).unwrap(),
                suffix,
                "l1_len={l1_len} lost unread suffix bytes"
            );
        }

        // R5-P1-2: Plain redirect substitutions parse and preserve last substitution status.
        let r_s1 = run_command(r#"x=ok >"$(echo out; false)" && echo wrong"#, Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_s1.exit_code, 1);
        assert!(r_s1.stdout.trim().is_empty());
        let r_s2 = run_command(
            r#"x=$(false) >"$(echo out; true)" && echo correct"#,
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_s2.exit_code, 0);
        assert_eq!(r_s2.stdout.trim(), "correct");
        let r_s3 = run_command(r#">"$(echo out; false)" && echo wrong"#, Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_s3.exit_code, 1);
        assert!(r_s3.stdout.trim().is_empty());

        // R5-P2: Plain fatal redirect arithmetic routes diagnostic only to fd2 and halts `;` and `||`.
        let err_f = base.join("err_r5");
        for sep in [";", "||"] {
            std::fs::write(&orig, b"KEEP\n").unwrap();
            let _ = std::fs::remove_file(&err_f);
            let r_f = run_command(
                &format!(r#"echo hi 2>err_r5 >"$((1/0))"{sep} echo yes >orig"#),
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_eq!(r_f.exit_code, 1, "sep={sep}");
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n", "sep={sep}");
            assert!(r_f.stderr.trim().is_empty(), "sep={sep} leaked stderr={:?}", r_f.stderr);
            assert!(
                std::fs::read_to_string(&err_f)
                    .unwrap()
                    .contains("division by zero"),
                "sep={sep} missing err_r5 diagnostic"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn a_lone_input_redirect_in_a_substitution_reads_the_file() {
        let dir = std::env::temp_dir().join(format!("fastsh_read_subst_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("v 1.txt"), "one\ntwo\n\n").unwrap();
        for (script, stdout) in [
            ("x=$(<'v 1.txt'); echo \"[$x]\"", "[one\ntwo]\n"),
            ("f='v 1.txt'; echo \"[$( < \"$f\" )]\"", "[one\ntwo]\n"),
            ("for w in $(<v*.txt); do echo \"$w\"; done", "one\ntwo\n"),
            ("a=($(<'v 1.txt')); echo ${#a[@]}", "2\n"),
            ("echo \"[`<'v 1.txt'`]\"", "[one\ntwo]\n"),
            ("cat() { echo mine; }; echo \"[$(<'v 1.txt')]\"", "[one\ntwo]\n"),
            // Only this exact form reads the file.
            ("echo \"[$(<'v 1.txt'; echo hi)]\"", "[hi]\n"),
            ("echo \"[$(<<<text)]\"; <'v 1.txt'; echo $?", "[]\n0\n"),
            ("x=$(<none.txt); echo \"$? [$x]\"", "1 []\n"),
        ] {
            let r = run_command(script, Some(&dir.to_string_lossy()), None).await.unwrap();
            assert_eq!(r.stdout, stdout, "{script}: {}", r.stderr);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn qa_r6_ws_split_nested_dispatch_subst_stderr_and_redir_globs() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_qa_r6_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        let cwd = base.to_string_lossy().into_owned();
        let orig = base.join("orig");
        let out_p = base.join("out");

        // R6-P0-1: Whitespace-only unquoted expansion splits adjacent redirect fragments (`or${s}ig`).
        for cmd in [
            r#"s=" "; echo hi >or${s}ig && echo success"#,
            r#"for i in 1; do s=" "; echo hi >or${s}ig && echo success; done"#,
        ] {
            std::fs::write(&orig, b"KEEP\n").unwrap();
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 1, "cmd={cmd} must fail ambiguous redirect");
            assert!(!r.stdout.contains("success"), "cmd={cmd}");
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n", "cmd={cmd}");
        }
        let r_quoted = run_command(r#"s=" "; echo hi >"or${s}ig""#, Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_quoted.exit_code, 0);
        assert_eq!(std::fs::read(base.join("or ig")).unwrap(), b"hi\n");

        // R6-P0-2: Quoted `$(...)` dispatches to plan.rs; quoted `"a&b"` and heredoc `a&b` never
        // trigger background `&` fallback.
        std::fs::write(&orig, b"KEEP\n").unwrap();
        let _ = std::fs::remove_file(&out_p);
        let r_qsub = run_command(
            r#"echo "$(x=orig; x=out $(true) >$x; echo $x)""#,
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_qsub.exit_code, 0, "stderr={}", r_qsub.stderr);
        assert_eq!(r_qsub.stdout.trim(), "out");
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");
        assert!(out_p.exists());

        for cmd in [
            r#"x=orig; x=out $(true) >"$x"; echo "$(echo "a&b")""#,
            r#"for i in 1; do x=orig; x=out $(true) >"$x"; echo "$(echo "a&b")"; done"#,
        ] {
            std::fs::write(&orig, b"KEEP\n").unwrap();
            let _ = std::fs::remove_file(&out_p);
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(r.stdout.trim(), "a&b", "cmd={cmd}");
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n", "cmd={cmd}");
            assert!(out_p.exists(), "cmd={cmd}");
        }

        let r_hd = run_command("cat <<EOF >hd_out\na&b\nEOF\n", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_hd.exit_code, 0, "stderr={}", r_hd.stderr);
        assert_eq!(std::fs::read(base.join("hd_out")).unwrap(), b"a&b\n");

        // R6-P0-3: Command substitutions and redirect target expansions inherit stderr append identity.
        let data = base.join("data");
        let same = base.join("same");
        let payload = vec![b'A'; 4 * 1024 * 1024];
        std::fs::write(&data, &payload).unwrap();
        std::fs::hard_link(&data, &same).unwrap();

        std::fs::write(&orig, b"KEEP\n").unwrap();
        let r_s1 = run_command(
            "echo \"$(cat data >>same)\"",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_s1.exit_code, 0);
        assert_eq!(std::fs::metadata(&data).unwrap().len(), payload.len() as u64);

        let r_s2 = run_command(
            "{ x=$(cat data >&2) && echo yes >orig; } 2>>same",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_s2.exit_code, 1);
        assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");
        assert!(std::fs::metadata(&data).unwrap().len() <= payload.len() as u64 + 64);

        std::fs::write(&data, &payload).unwrap();
        let r_s3 = run_command(
            r#"echo z 2>>same >"$(cat data >&2; echo out_s3)""#,
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_s3.exit_code, 0);
        assert!(std::fs::metadata(&data).unwrap().len() <= payload.len() as u64 + 64);
        let _ = std::fs::remove_file(&same);
        let _ = std::fs::remove_file(&data);

        // R6-P0-3 (locked dst inside redirect subst) & R6-P0-4 (group/pipeline stderr failure before `&&`).
        let src = base.join("src");
        let dst = base.join("dst");
        std::fs::write(&src, vec![b'S'; 196_608]).unwrap();
        std::fs::write(&dst, b"").unwrap();
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{LockFileEx, UnlockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
            let lock_fh = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&dst)
                .unwrap();
            let mut ov: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.Anonymous.Anonymous.Offset = 65_536;
            let locked = unsafe {
                LockFileEx(
                    lock_fh.as_raw_handle() as _,
                    LOCKFILE_EXCLUSIVE_LOCK,
                    0,
                    1,
                    0,
                    &mut ov,
                )
            };
            assert_ne!(locked, 0, "LockFileEx on dst failed");

            std::fs::write(&orig, b"KEEP\n").unwrap();
            let r_sub_lock = run_command(
                r#"echo z 2>dst >"$(cat src >&2 && echo yes >orig; echo out_sl)""#,
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_eq!(r_sub_lock.exit_code, 1, "locked redirect subst must fail");
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

            std::fs::write(&orig, b"KEEP\n").unwrap();
            let r_grp_err = run_command(
                r#"{ python -c "import sys; sys.stderr.write('X'*196608)" && echo yes >orig; } 2>dst"#,
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_eq!(r_grp_err.exit_code, 1);
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

            std::fs::write(&orig, b"KEEP\n").unwrap();
            let r_pipe_err = run_command(
                r#"{ echo hi | python -c "import sys; sys.stderr.write('X'*196608)" && echo yes >orig; } 2>dst"#,
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_eq!(r_pipe_err.exit_code, 1);
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

            let r_status = run_command(
                r#"{ python -c "import sys; sys.stderr.write('X'*196608)"; echo $?; } 2>dst"#,
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_eq!(r_status.stdout.trim(), "1");

            unsafe {
                UnlockFileEx(lock_fh.as_raw_handle() as _, 0, 1, 0, &mut ov);
            }
        }

        // R6-P1-1: Redirect glob expansion (`cat <fi* >out`).
        std::fs::write(base.join("file_glob_only"), b"abc\n").unwrap();
        let r_glob = run_command("cat <file_glob_* >out_glob", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_glob.exit_code, 0, "stderr={}", r_glob.stderr);
        assert_eq!(std::fs::read(base.join("out_glob")).unwrap(), b"abc\n");

        // R6-P1-2: `cd sub && cd .. >../out` validates `>../out` against entry dir `sub` under `--root`.
        let r_cd_r = crate::shell::run_command_with_root(
            "cd sub && cd .. >../out_cd",
            Some(&cwd),
            Some(5_000),
            Some(&base),
        )
        .await
        .unwrap();
        assert_eq!(r_cd_r.exit_code, 0, "stderr={}", r_cd_r.stderr);
        assert!(base.join("out_cd").exists());

        // R6-P1-3: Input duplication (`0<&0` and `<&0`) works cleanly.
        for cmd in [
            "cat <file_glob_only 0<&0 >out_in0",
            "cat <file_glob_only <&0 >out_in1",
        ] {
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
        }
        assert_eq!(std::fs::read(base.join("out_in0")).unwrap(), b"abc\n");
        assert_eq!(std::fs::read(base.join("out_in1")).unwrap(), b"abc\n");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn qa_r7_glob_escape_dotfiles_ifs_input_dup_procsub_stderr_pipeline_race_and_heredoc_paren()
    {
        let base = std::env::temp_dir().join(format!("fastsh_v2_qa_r7_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("[x]")).unwrap();
        std::fs::create_dir_all(base.join("x")).unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // R7-P0-1: Relative glob inside a directory named `[x]` never matches sibling `x/orig`.
        let bx_orig = base.join("[x]").join("orig");
        let x_orig = base.join("x").join("orig");
        std::fs::write(&bx_orig, b"KEEP\n").unwrap();
        std::fs::write(&x_orig, b"KEEP\n").unwrap();
        let bx_cwd = base.join("[x]").to_string_lossy().into_owned();
        let r_cwd_glob = run_command("echo z >or*", Some(&bx_cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_cwd_glob.exit_code, 0, "stderr={}", r_cwd_glob.stderr);
        assert_eq!(std::fs::read(&bx_orig).unwrap(), b"z\n");
        assert_eq!(std::fs::read(&x_orig).unwrap(), b"KEEP\n");

        // R7-P0-2: Per-char quoting keeps `"[x]"fi*` and `\[x\]fi*` literal while `"f"$p` expands `$p`.
        let bfile = base.join("[x]file");
        let xfile = base.join("xfile");
        let plain_file = base.join("file");
        std::fs::write(&bfile, b"bracket\n").unwrap();
        std::fs::write(&xfile, b"plain\n").unwrap();
        std::fs::write(&plain_file, b"abc\n").unwrap();
        let r_q1 = run_command(r#"echo z >"[x]"fi*"#, Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_q1.exit_code, 0, "stderr={}", r_q1.stderr);
        assert_eq!(std::fs::read(&bfile).unwrap(), b"z\n");
        assert_eq!(std::fs::read(&xfile).unwrap(), b"plain\n");

        std::fs::write(&bfile, b"bracket\n").unwrap();
        let r_q2 = run_command(r#"echo z >\[x\]fi*"#, Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_q2.exit_code, 0, "stderr={}", r_q2.stderr);
        assert_eq!(std::fs::read(&bfile).unwrap(), b"z\n");
        assert_eq!(std::fs::read(&xfile).unwrap(), b"plain\n");

        let r_q3 = run_command(r#"p="i*"; cat <"f"$p >out_fp"#, Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_q3.exit_code, 0, "stderr={}", r_q3.stderr);
        assert_eq!(std::fs::read(base.join("out_fp")).unwrap(), b"abc\n");

        // R7-P0-3: Wildcard `*secret` / `?secret` / `[.]secret` never matches `.secret`; explicit `.*cret` and `sub/.*cret` do.
        let secret = base.join(".secret");
        std::fs::write(&secret, b"KEEP\n").unwrap();
        for bad_dot in ["echo z >*secret", "echo z >?secret"] {
            let r_dot1 = run_command(bad_dot, Some(&cwd), Some(5_000))
                .await
                .unwrap();
            assert_ne!(r_dot1.exit_code, 0, "cmd={bad_dot}");
            assert_eq!(std::fs::read(&secret).unwrap(), b"KEEP\n", "cmd={bad_dot}");
        }
        let r_bdot = run_command("echo z >[.]secret", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_bdot.exit_code, 0, "stderr={}", r_bdot.stderr);
        assert_eq!(std::fs::read(&secret).unwrap(), b"KEEP\n");
        assert_eq!(std::fs::read(base.join("[.]secret")).unwrap(), b"z\n");

        let r_dot2 = run_command("echo z >.*cret", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_dot2.exit_code, 0, "stderr={}", r_dot2.stderr);
        assert_eq!(std::fs::read(&secret).unwrap(), b"z\n");

        std::fs::create_dir_all(base.join("sub")).unwrap();
        let sub_secret = base.join("sub").join(".secret");
        std::fs::write(&sub_secret, b"KEEP\n").unwrap();
        let r_sdot1 = run_command("echo z >sub/*secret", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_ne!(r_sdot1.exit_code, 0);
        assert_eq!(std::fs::read(&sub_secret).unwrap(), b"KEEP\n");
        let r_sdot2 = run_command("echo z >sub/.*cret", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_sdot2.exit_code, 0, "stderr={}", r_sdot2.stderr);
        assert_eq!(std::fs::read(&sub_secret).unwrap(), b"z\n");

        // R7-P0-4: Unicode spaces (U+00A0, U+2003) are NOT IFS whitespace and stay in filenames.
        let orig = base.join("orig");
        for sp in ['\u{00A0}', '\u{2003}'] {
            std::fs::write(&orig, b"KEEP\n").unwrap();
            let cmd = format!("s=\"{sp}\"; echo hi >orig${{s}}");
            let r_u = run_command(&cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r_u.exit_code, 0, "stderr={}", r_u.stderr);
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");
            let target = base.join(format!("orig{sp}"));
            assert_eq!(std::fs::read(&target).unwrap(), b"hi\n");
        }

        // R7-P0-5: Malformed fd dups fail without running command; spaced `<& 0` works.
        for bad in [
            "echo hi <&0abc >orig",
            "echo hi 0<&0abc >orig",
            "echo hi 2>&1abc >orig",
        ] {
            std::fs::write(&orig, b"KEEP\n").unwrap();
            let res = run_command(bad, Some(&cwd), Some(5_000)).await;
            assert!(
                res.is_err() || res.as_ref().unwrap().exit_code != 0,
                "bad={bad} must fail"
            );
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");
        }
        let r_sp_dup = run_command("cat <file <& 0 >out_sp0", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_sp_dup.exit_code, 0, "stderr={}", r_sp_dup.stderr);
        assert_eq!(std::fs::read(base.join("out_sp0")).unwrap(), b"abc\n");

        // R7-P0-6: `diff <(...)` inherits stderr append identity and write-error attribution.
        let data = base.join("data");
        let same = base.join("same");
        let payload = vec![b'A'; 4 * 1024 * 1024];
        std::fs::write(&data, &payload).unwrap();
        std::fs::hard_link(&data, &same).unwrap();
        let r_ps_app = run_command(
            "{ diff <(cat data >&2) <(true); } 2>>same",
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_ps_app.exit_code, 0);
        assert!(std::fs::metadata(&data).unwrap().len() <= payload.len() as u64 + 64);
        let _ = std::fs::remove_file(&same);
        let _ = std::fs::remove_file(&data);

        // R7-P0-6 (locked dst in diff proc-sub) & R7-P0-7 (pipeline stage 0 finishes early,
        // never stealing stage 1's stderr write failure).
        let src = base.join("src");
        let dst = base.join("dst");
        std::fs::write(&src, vec![b'S'; 196_608]).unwrap();
        std::fs::write(&dst, b"").unwrap();
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{LockFileEx, UnlockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
            let lock_fh = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&dst)
                .unwrap();
            let mut ov: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.Anonymous.Anonymous.Offset = 65_536;
            let locked = unsafe {
                LockFileEx(
                    lock_fh.as_raw_handle() as _,
                    LOCKFILE_EXCLUSIVE_LOCK,
                    0,
                    1,
                    0,
                    &mut ov,
                )
            };
            assert_ne!(locked, 0, "LockFileEx on dst failed");

            std::fs::write(&orig, b"KEEP\n").unwrap();
            let r_ps_lock = run_command(
                "{ diff <(cat src >&2 && echo yes >orig) <(true); } 2>dst",
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_eq!(r_ps_lock.exit_code, 1);
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

            std::fs::write(&orig, b"KEEP\n").unwrap();
            let r_race = run_command(
                r#"{ python -c "import time; time.sleep(0.15)" | python -c "import sys, time; sys.stderr.write('X'*196608); sys.stderr.flush(); time.sleep(0.45)" && echo yes >orig; } 2>dst"#,
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_eq!(r_race.exit_code, 1);
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n");

            let r_race_q = run_command(
                r#"{ python -c "import time; time.sleep(0.15)" | python -c "import sys, time; sys.stderr.write('X'*196608); sys.stderr.flush(); time.sleep(0.45)"; echo $?; } 2>dst"#,
                Some(&cwd),
                Some(5_000),
            )
            .await
            .unwrap();
            assert_eq!(r_race_q.stdout.trim(), "1");

            unsafe {
                UnlockFileEx(lock_fh.as_raw_handle() as _, 0, 1, 0, &mut ov);
            }
        }

        // R7-P1-1: Heredoc containing `)` inside `$(...)` parses and runs cleanly.
        for cmd in [
            "echo \"$(cat <<EOF\na)&b\nEOF\n)\"",
            "echo \"$(cat <<'EOF'\na)&b\nEOF\n)\"",
        ] {
            let r_hp = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r_hp.exit_code, 0, "cmd={cmd} stderr={}", r_hp.stderr);
            assert_eq!(r_hp.stdout.trim(), "a)&b", "cmd={cmd}");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn qa_r8_drive_rel_param_quotes_posix_classes_read_escapes_adj_redirs_paren_and_root_glob()
    {
        let base = std::env::temp_dir().join(format!("fastsh_v2_qa_r8_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // R8-P0-1: Drive-relative glob & direct drive-relative path open the matched file inside `sub`,
        // never opening or creating a file in the parent / OS process working directory.
        let drive = cwd
            .chars()
            .next()
            .filter(|c| c.is_ascii_alphabetic())
            .unwrap_or('C');
        let parent_file = base.join("file");
        let parent_fizz = base.join("fizz");
        let sub_file = base.join("sub").join("file");
        std::fs::write(&parent_file, b"KEEP\n").unwrap();
        std::fs::write(&parent_fizz, b"KEEP\n").unwrap();
        std::fs::write(&sub_file, b"KEEP\n").unwrap();
        for cmd in [
            format!("cd sub && echo z >{drive}:fi*"),
            format!("for i in 1; do cd sub && echo z >{drive}:fi*; done"),
        ] {
            std::fs::write(&parent_file, b"KEEP\n").unwrap();
            std::fs::write(&sub_file, b"KEEP\n").unwrap();
            let r = run_command(&cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(std::fs::read(&sub_file).unwrap(), b"z\n", "cmd={cmd}");
            assert_eq!(std::fs::read(&parent_file).unwrap(), b"KEEP\n", "cmd={cmd}");
            assert_eq!(std::fs::read(&parent_fizz).unwrap(), b"KEEP\n", "cmd={cmd}");
        }
        // Also when parent `file` does NOT exist: must write `sub/file` without creating parent `file`.
        let _ = std::fs::remove_file(&parent_file);
        std::fs::write(&sub_file, b"KEEP\n").unwrap();
        let r_dr2 = run_command(
            &format!("cd sub && echo z >{drive}:fi*"),
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_dr2.exit_code, 0, "stderr={}", r_dr2.stderr);
        assert_eq!(std::fs::read(&sub_file).unwrap(), b"z\n");
        assert!(!parent_file.exists(), "must not create parent file");

        // R8-P0-2: Quotes inside parameter default/alternate (`:-`, `-`, `:+`, `+`) survive splitting & globbing.
        let bfile = base.join("[x]file");
        let xfile = base.join("xfile");
        let orig = base.join("orig");
        let sp_orig = base.join(" orig");
        for cmd in [
            r#"echo z >${unset_xyz:-"[x]"fi*}"#,
            r#"for i in 1; do echo z >${unset_xyz:-"[x]"fi*}; done"#,
            r#"echo z >${unset_xyz-"[x]"fi*}"#,
            r#"v=1; echo z >${v:+"[x]"fi*}"#,
            r#"echo z >${a:-${b:-"[x]"fi*}}"#,
        ] {
            std::fs::write(&bfile, b"KEEP\n").unwrap();
            std::fs::write(&xfile, b"KEEP\n").unwrap();
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(std::fs::read(&bfile).unwrap(), b"z\n", "cmd={cmd}");
            assert_eq!(std::fs::read(&xfile).unwrap(), b"KEEP\n", "cmd={cmd}");
        }
        for cmd in [
            r#"echo z >${unset_xyz:-" orig"}"#,
            r#"for i in 1; do echo z >${unset_xyz:-" orig"}; done"#,
            r#"echo z >${unset_xyz:-' orig'}"#,
            r#"echo z >${unset_xyz:-\ orig}"#,
            r#"v=1; echo z >${v:+" orig"}"#,
        ] {
            std::fs::write(&orig, b"KEEP\n").unwrap();
            let _ = std::fs::remove_file(&sp_orig);
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n", "cmd={cmd}");
            assert_eq!(std::fs::read(&sp_orig).unwrap(), b"z\n", "cmd={cmd}");
        }
        // Unquoted multi-word default splits into 2 fields (rejected as ambiguous redirect).
        std::fs::write(&orig, b"KEEP\n").unwrap();
        let r_unq2 = run_command("echo z >${unset_xyz:-a b}", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_ne!(r_unq2.exit_code, 0);

        // R8-P0-3: POSIX named bracket classes (`[[:digit:]]`, `[[:bogus:]]`) never stop at inner `]`.
        let one_file = base.join("1file");
        let d_br_file = base.join("d]file");
        for cmd in [
            "echo z >[[:digit:]]file",
            "for i in 1; do echo z >[[:digit:]]file; done",
        ] {
            std::fs::write(&one_file, b"KEEP\n").unwrap();
            std::fs::write(&d_br_file, b"KEEP\n").unwrap();
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(std::fs::read(&one_file).unwrap(), b"z\n", "cmd={cmd}");
            assert_eq!(std::fs::read(&d_br_file).unwrap(), b"KEEP\n", "cmd={cmd}");
        }
        // Invalid class name must never match `d]file` or `1file`.
        std::fs::write(&one_file, b"KEEP\n").unwrap();
        std::fs::write(&d_br_file, b"KEEP\n").unwrap();
        let r_bogus = run_command("echo z >[[:bogus:]]file", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(std::fs::read(&one_file).unwrap(), b"KEEP\n");
        assert_eq!(std::fs::read(&d_br_file).unwrap(), b"KEEP\n");
        let _ = r_bogus;

        // R8-P0-4: `read` keeps escaped IFS whitespace literal through field assignment.
        let inp = base.join("inp");
        let or_file = base.join("or");
        let or_ig_file = base.join("or ig");
        std::fs::write(&inp, b"or\\ ig tail\n").unwrap();
        for cmd in [
            r#"read a b <inp; echo z >"$a"; printf '%s|%s\n' "$a" "$b""#,
            r#"for i in 1; do read a b <inp; echo z >"$a"; printf '%s|%s\n' "$a" "$b"; done"#,
        ] {
            std::fs::write(&or_file, b"KEEP\n").unwrap();
            let _ = std::fs::remove_file(&or_ig_file);
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(r.stdout.trim(), "or ig|tail", "cmd={cmd}");
            assert_eq!(std::fs::read(&or_file).unwrap(), b"KEEP\n", "cmd={cmd}");
            assert_eq!(std::fs::read(&or_ig_file).unwrap(), b"z\n", "cmd={cmd}");
        }
        // `read -r` still splits on space and keeps backslash.
        let r_rr = run_command(
            r#"read -r a b <inp; printf '%s|%s\n' "$a" "$b""#,
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_rr.exit_code, 0, "stderr={}", r_rr.stderr);
        assert_eq!(r_rr.stdout.trim(), "or\\|ig tail");

        // R8-P1-1: Adjacent redirects after fd-dup (`2>&1>out`, `<&0>out`, `2>& 1>out`).
        for (cmd, fname) in [
            ("echo hi 2>&1>out_adj1", "out_adj1"),
            ("echo hi <&0>out_adj2", "out_adj2"),
            ("echo hi 2>& 1>out_adj3", "out_adj3"),
            ("for i in 1; do echo hi 2>&1>out_adj4; done", "out_adj4"),
            ("for i in 1; do echo hi <&0>out_adj5; done", "out_adj5"),
        ] {
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(std::fs::read(base.join(fname)).unwrap(), b"hi\n", "cmd={cmd}");
        }

        // R8-P1-2: Parameter length `${#x}` inside `$(...)` is not mistaken for a comment.
        for cmd in [
            r#"x=abc; echo "$(echo ${#x})""#,
            r#"for i in 1; do x=abc; echo "$(echo ${#x})"; done"#,
        ] {
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(r.stdout.trim(), "3", "cmd={cmd}");
        }

        // R8-P1-3: Arithmetic shift `$((1 << 3))` followed by newline inside `$(...)` is not a heredoc.
        for cmd in [
            "x=abc; echo \"$(echo $((1 << 3))\n)\"",
            "for i in 1; do x=abc; echo \"$(echo $((1 << 3))\n)\"\ndone",
        ] {
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(r.stdout.trim(), "8", "cmd={cmd}");
        }

        // R8-P1-4: Absolute glob inside `--root D` (`cat <"D"/fi*`) succeeds without rejecting drive ancestors,
        // while a glob enumerating the parent directory of `--root D` is still blocked.
        let _ = std::fs::remove_file(&parent_fizz);
        let root_file = base.join("file");
        std::fs::write(&root_file, b"abc\n").unwrap();
        let d_fwd = cwd.replace('\\', "/");
        for cmd in [
            format!("cat <\"{d_fwd}\"/fi*"),
            format!("for i in 1; do cat <\"{d_fwd}\"/fi*; done"),
        ] {
            let r = crate::shell::run_command_with_root(
                &cmd,
                Some(&cwd),
                Some(5_000),
                Some(base.as_path()),
            )
            .await
            .unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(r.stdout, "abc\n", "cmd={cmd}");
        }
        let parent_glob = format!(
            "cat <\"{}\"/*",
            base.parent().unwrap().to_string_lossy().replace('\\', "/")
        );
        let r_esc = crate::shell::run_command_with_root(
            &parent_glob,
            Some(&cwd),
            Some(5_000),
            Some(base.as_path()),
        )
        .await
        .unwrap();
        assert_ne!(r_esc.exit_code, 0, "parent dir glob must be blocked by --root");
        assert!(
            r_esc.stderr.contains("blocked by --root"),
            "stderr={}",
            r_esc.stderr
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn qa_r9_array_defaults_quoted_patterns_collating_ranges_read_eof_and_line_cont() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_qa_r9_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // R9-P0-1: Quoted array / `$@` inside default or alternate splits into N fields (never joins into `a b`).
        let ab = base.join("a b");
        let fa = base.join("a");
        let fb = base.join("b");
        for cmd in [
            r#"arr=(a b); echo z >${unset_xyz:-"${arr[@]}"}"#,
            r#"for i in 1; do arr=(a b); echo z >${unset_xyz:-"${arr[@]}"}; done"#,
            r#"arr=(a b); echo z >"${unset_xyz:-${arr[@]}}""#,
            r#"arr=(a b); echo z >"${unset_xyz:-"${arr[@]}"}""#,
            r#"v=x; arr=(a b); echo z >${v:+"${arr[@]}"}"#,
            r#"f() { echo z >${unset_xyz:-"$@"}; }; f a b"#,
        ] {
            std::fs::write(&ab, b"KEEP\n").unwrap();
            std::fs::write(&fa, b"KEEP\n").unwrap();
            std::fs::write(&fb, b"KEEP\n").unwrap();
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_ne!(r.exit_code, 0, "cmd={cmd} must fail with ambiguous redirect");
            assert_eq!(std::fs::read(&ab).unwrap(), b"KEEP\n", "cmd={cmd}");
            assert_eq!(std::fs::read(&fa).unwrap(), b"KEEP\n", "cmd={cmd}");
            assert_eq!(std::fs::read(&fb).unwrap(), b"KEEP\n", "cmd={cmd}");
        }
        // Single-element array with space and `${arr[*]}` DO write `a b`.
        for cmd in [
            r#"arr=("a b"); echo z >${unset_xyz:-"${arr[@]}"}"#,
            r#"arr=(a b); echo z >${unset_xyz:-"${arr[*]}"}"#,
        ] {
            std::fs::write(&ab, b"KEEP\n").unwrap();
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(std::fs::read(&ab).unwrap(), b"z\n", "cmd={cmd}");
        }
        // Empty array inside `${u:-"${arr[@]}"}` produces 0 fields (while `${u:-""}` produces 1 empty field).
        let r_empty_arr = run_command(
            r#"arr=(); f() { echo "$#"; }; f ${unset_xyz:-"${arr[@]}"}"#,
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_empty_arr.exit_code, 0, "stderr={}", r_empty_arr.stderr);
        assert_eq!(r_empty_arr.stdout.trim(), "0");

        // R9-P0-2: Quoted/escaped `-` and `!` inside `${x#pat}` and `case` patterns stay literal.
        let morig = base.join("morig");
        let borig = base.join("borig");
        let orig = base.join("orig");
        let nine_orig = base.join("9orig");
        for (cmd, expected_target, kept) in [
            (r#"x=morig; echo z >"${x#[a"-"z]}""#, &morig, &orig),
            (r#"for i in 1; do x=morig; echo z >"${x#[a"-"z]}"; done"#, &morig, &orig),
            (r#"x=borig; echo z >"${x#[a\-z[:digit:]]}""#, &borig, &orig),
            (r#"for i in 1; do x=borig; echo z >"${x#[a\-z[:digit:]]}"; done"#, &borig, &orig),
            (r#"x=9orig; echo z >"${x#["!"[:digit:]]}""#, &orig, &nine_orig),
            (r#"x=9orig; echo z >"${x#["!"a]}""#, &nine_orig, &orig),
            (r#"x=9orig; echo z >"${x#[\![:digit:]]}""#, &orig, &nine_orig),
        ] {
            std::fs::write(&morig, b"KEEP\n").unwrap();
            std::fs::write(&borig, b"KEEP\n").unwrap();
            std::fs::write(&orig, b"KEEP\n").unwrap();
            std::fs::write(&nine_orig, b"KEEP\n").unwrap();
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(std::fs::read(expected_target).unwrap(), b"z\n", "cmd={cmd}");
            assert_eq!(std::fs::read(kept).unwrap(), b"KEEP\n", "cmd={cmd}");
        }
        let r_case_b = run_command(
            r#"case b in [a\-z[:digit:]]) echo yes ;; *) echo no ;; esac"#,
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_case_b.stdout.trim(), "no");
        let r_case_a = run_command(
            r#"case a in [a\-z[:digit:]]) echo yes ;; *) echo no ;; esac"#,
            Some(&cwd),
            Some(5_000),
        )
        .await
        .unwrap();
        assert_eq!(r_case_a.stdout.trim(), "yes");

        // R9-P0-3: Bracketed collating endpoints (`[[.a.]-[.z.]]`, `[a-[.z.]]`, `[[.a.]-z]`) form ranges,
        // while `[a-[:digit:]]` is invalid (matches nothing) and `[[:digit:]-a]` treats `-` literally.
        let mfile = base.join("mfile");
        let dash_file = base.join("-file");
        for cmd in [
            "echo z >[[.a.]-[.z.]]file",
            "for i in 1; do echo z >[[.a.]-[.z.]]file; done",
            "echo z >[a-[.z.]]file",
            "echo z >[[.a.]-z]file",
        ] {
            std::fs::write(&mfile, b"KEEP\n").unwrap();
            std::fs::write(&dash_file, b"KEEP\n").unwrap();
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert_eq!(std::fs::read(&mfile).unwrap(), b"z\n", "cmd={cmd}");
            assert_eq!(std::fs::read(&dash_file).unwrap(), b"KEEP\n", "cmd={cmd}");
        }
        let f_dash = base.join("file-");
        let f_three = base.join("file3");
        std::fs::write(&f_dash, b"KEEP\n").unwrap();
        std::fs::write(&f_three, b"KEEP\n").unwrap();
        let _ = run_command("echo z >file[a-[:digit:]]", Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(std::fs::read(&f_dash).unwrap(), b"KEEP\n");
        assert_eq!(std::fs::read(&f_three).unwrap(), b"KEEP\n");

        // R9-P0-4: `read` hitting EOF (unterminated line or unfinished `\<LF>` continuation) assigns vars
        // AND returns exit status 1 so guarded `&& echo z >"$a"` does NOT run.
        let inp = base.join("inp");
        let origfoo = base.join("origfoo");
        for (data, expected_var) in [
            (&b"orig\\\n"[..], "orig"),
            (&b"orig\\"[..], "orig"),
            (&b"orig"[..], "orig"),
            (&b"or\\\nig\\\n"[..], "orig"),
            (&b"orig\\\nfoo"[..], "origfoo"),
        ] {
            std::fs::write(&inp, data).unwrap();
            std::fs::write(&orig, b"KEEP\n").unwrap();
            std::fs::write(&origfoo, b"KEEP\n").unwrap();
            for cmd in [
                r#"read a <inp && echo z >"$a""#,
                r#"for i in 1; do read a <inp && echo z >"$a"; done"#,
            ] {
                let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
                assert_ne!(r.exit_code, 0, "data={data:?} cmd={cmd}");
                assert_eq!(std::fs::read(&orig).unwrap(), b"KEEP\n", "data={data:?}");
                assert_eq!(std::fs::read(&origfoo).unwrap(), b"KEEP\n", "data={data:?}");
            }
            let r_val = run_command(r#"read a <inp; printf '%s|%s\n' "$?" "$a""#, Some(&cwd), Some(5_000))
                .await
                .unwrap();
            assert_eq!(r_val.stdout.trim(), format!("1|{expected_var}"), "data={data:?}");
        }
        // Control: properly newline-terminated continuation exits 0 and runs `&&`.
        std::fs::write(&inp, b"orig\\\nfoo\n").unwrap();
        std::fs::write(&origfoo, b"KEEP\n").unwrap();
        let r_ok_cont = run_command(r#"read a <inp && echo z >"$a""#, Some(&cwd), Some(5_000))
            .await
            .unwrap();
        assert_eq!(r_ok_cont.exit_code, 0, "stderr={}", r_ok_cont.stderr);
        assert_eq!(std::fs::read(&origfoo).unwrap(), b"z\n");

        // R9-P1-1: Line continuation `\<LF>` and `\<CRLF>` inside parameter default never creates an empty first field.
        for cmd in [
            "echo z >${unset_xyz:-\\\n orig}",
            "for i in 1; do echo z >${unset_xyz:-\\\n orig}\ndone",
            "echo z >${unset_xyz:-\\\r\n orig}",
        ] {
            std::fs::write(&orig, b"KEEP\n").unwrap();
            let r = run_command(cmd, Some(&cwd), Some(5_000)).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd:?} stderr={}", r.stderr);
            assert_eq!(std::fs::read(&orig).unwrap(), b"z\n", "cmd={cmd:?}");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn sourced_file_respects_1mib_read_cap() {
        let dir = std::env::temp_dir().join(format!(
            "fastsh_plan_source_cap_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let exact = dir.join("exact_1mib.sh");
        let over = dir.join("over_1mib.sh");
        let mut exact_bytes = vec![b'#'; 1024 * 1024];
        exact_bytes[1024 * 1024 - 1] = b'\n';
        std::fs::write(&exact, &exact_bytes).unwrap();
        let mut over_bytes = exact_bytes;
        over_bytes.push(b'\n');
        std::fs::write(&over, &over_bytes).unwrap();

        let env = std::collections::HashMap::new();
        let inspect = |script: &str| {
            let stmts = super::parse_script(script).unwrap();
            let mut check = super::Preflight::new(&env, &dir);
            check.sequence(&stmts);
            check.issue
        };

        assert!(
            inspect("source exact_1mib.sh").is_none(),
            "file of exactly 1 MiB should be pre-read without fallback"
        );
        let over_issue = inspect("source over_1mib.sh").expect("file > 1 MiB should trigger cap");
        assert!(
            over_issue.contains("cannot be read before the script starts"),
            "{over_issue}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lacks_command_offloads_path_probe_and_preserves_classification() {
        let cwd = std::env::temp_dir();
        assert!(!super::lacks_command("echo", &["hi".to_string()], &cwd).await);
        assert!(!super::lacks_command("C:/Windows/System32/cmd.exe", &[], &cwd).await);
        assert!(!super::lacks_command("cmd", &[], &cwd).await);
        assert!(
            super::lacks_command("fastsh_definitely_nonexistent_cmd_9f8e7d6c", &[], &cwd).await
        );
    }
}
