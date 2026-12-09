use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use deno_task_shell::{ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader, ShellPipeWriter};
use futures::future::LocalBoxFuture;
use futures::FutureExt;
use grep_matcher::Matcher;
use grep_regex::RegexMatcherBuilder;
use serde_json::{Map, Number, Value};

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::shell::search::{WalkConfig, WorkspaceWalk};
use crate::shell::{arg_strings, canonicalize_clean, format_path_display, ExecCtx, PathAccess};
use crate::workspace_cache;

const MAX_JQ_DEPTH: usize = 64;
const MAX_OUTLINE_FILE_BYTES: u64 = 2 * 1024 * 1024;

// ============================================================================
// Built-in: `jq` (pure Rust on serde_json)
// ============================================================================

pub struct JqCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for JqCommand {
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
                run_jq_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(crate) const JQ_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("raw_output", Some('r'), Some("raw-output")),
    FlagSpec::flag("raw_input", Some('R'), Some("raw-input")),
    FlagSpec::flag("compact_output", Some('c'), Some("compact-output")),
    FlagSpec::flag("null_input", Some('n'), Some("null-input")),
    FlagSpec::flag("slurp", Some('s'), Some("slurp")),
    FlagSpec::flag("exit_status", Some('e'), Some("exit-status")),
    FlagSpec::flag("monochrome", Some('M'), Some("monochrome-output")),
    FlagSpec::flag("sort_keys", Some('S'), Some("sort-keys")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_jq_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("jq", JQ_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 2;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "jq",
            "[OPTIONS] [FILTER] [FILE...]",
            "Filter and transform JSON inputs.",
            JQ_SPECS,
        );
        let _ = stdout.write_all(usage.as_bytes());
        return 0;
    }
    let raw_out = parsed.has("raw_output");
    let raw_input = parsed.has("raw_input");
    let compact = parsed.has("compact_output");
    let null_input = parsed.has("null_input");
    let slurp = parsed.has("slurp");
    let exit_status = parsed.has("exit_status");
    let pos = parsed.into_positionals();
    let expr_str = pos.first().cloned().unwrap_or_else(|| ".".to_string());
    let files = if pos.len() > 1 { pos[1..].to_vec() } else { Vec::new() };
    let ast = match parse_jq_expr(&expr_str) {
        Ok(a) => a,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 3;
        }
    };

    let roots = if null_input {
        vec![Value::Null]
    } else {
        let targets = if files.is_empty() {
            vec!["-".to_string()]
        } else {
            files
        };

        let mut inputs: Vec<Value> = Vec::new();
        let mut raw_slurp_buf = String::new();
        for t in targets {
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return 124;
            }
            let raw_bytes = if t == "-" {
                let mut b = Vec::new();
                if let Err(e) = stdin.clone().pipe_to(&mut b) {
                    let _ = stderr.write_line(&format!("jq: {e}"));
                    return 2;
                }
                b
            } else {
                let full = match ctx.resolve_path(cwd, &t, PathAccess::Read) {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
                        return 1;
                    }
                };
                match workspace_cache::global().read_file_verified(&full) {
                    Ok(b) => (*b).clone(),
                    Err(e) => {
                        let _ = stderr.write_line(&format!("jq: {t}: {e}"));
                        return 2;
                    }
                }
            };
            let decoded =
                crate::encoding::decode_vec_smart(raw_bytes, ctx.fallback_preference(), true);
            ctx.record_lossy_replacements(decoded.invalid_sequences);
            let raw_text = decoded.text;
            let text = raw_text.strip_prefix('\u{feff}').unwrap_or(&raw_text);
            if raw_input {
                if slurp {
                    raw_slurp_buf.push_str(text);
                } else {
                    for line in text.lines() {
                        inputs.push(Value::String(line.trim_end_matches('\r').to_string()));
                    }
                }
            } else {
                let de = serde_json::Deserializer::from_str(text).into_iter::<Value>();
                for item in de {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    match item {
                        Ok(v) => inputs.push(v),
                        Err(e) => {
                            let _ = stderr.write_line(&format!("jq: JSON parse error: {e}"));
                            return 4;
                        }
                    }
                }
            }
        }

        if raw_input && slurp {
            vec![Value::String(raw_slurp_buf)]
        } else if slurp {
            vec![Value::Array(inputs)]
        } else {
            inputs
        }
    };
    let mut results = Vec::new();
    for root in roots {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return 124;
        }
        match eval_jq(&ast, &root, &ctx.stats.abort_flag) {
            Ok(mut vals) => results.append(&mut vals),
            Err(e) => {
                if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                    return 124;
                }
                let _ = stderr.write_line(&e);
                return 5;
            }
        }
    }

    let mut out = String::new();
    let mut last_truthy = false;
    for v in &results {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return 124;
        }
        last_truthy = !matches!(v, Value::Null | Value::Bool(false));
        if raw_out {
            if let Value::String(s) = v {
                out.push_str(s);
                out.push('\n');
                continue;
            }
        }
        let s = if compact {
            serde_json::to_string(v).unwrap_or_default()
        } else {
            serde_json::to_string_pretty(v).unwrap_or_default()
        };
        out.push_str(&s);
        out.push('\n');
    }
    if !out.is_empty() {
        let _ = stdout.write_all(out.as_bytes());
    }
    if exit_status && (!last_truthy || results.is_empty()) {
        1
    } else {
        0
    }
}

#[derive(Clone, Debug)]
enum JqExpr {
    Identity,
    Empty,
    Literal(Value),
    Pipe(Box<JqExpr>, Box<JqExpr>),
    Comma(Box<JqExpr>, Box<JqExpr>),
    Field(String, bool),
    Index(Box<JqExpr>, bool),
    Slice(Option<Box<JqExpr>>, Option<Box<JqExpr>>, bool),
    Iter(bool),
    Builtin(String, Option<Box<JqExpr>>),
    BinOp(String, Box<JqExpr>, Box<JqExpr>),
    Neg(Box<JqExpr>),
    ArrayCtor(Option<Box<JqExpr>>),
    ObjCtor(Vec<(JqKey, JqExpr)>),
    IfElse(Box<JqExpr>, Box<JqExpr>, Box<JqExpr>),
}

#[derive(Clone, Debug)]
enum JqKey {
    Static(String),
    Dynamic(JqExpr),
}

impl Drop for JqExpr {
    fn drop(&mut self) {
        fn drain_children(node: &mut JqExpr, stack: &mut Vec<JqExpr>) {
            match node {
                JqExpr::Identity
                | JqExpr::Empty
                | JqExpr::Literal(_)
                | JqExpr::Field(_, _)
                | JqExpr::Iter(_) => {}
                JqExpr::Pipe(a, b) | JqExpr::Comma(a, b) | JqExpr::BinOp(_, a, b) => {
                    stack.push(std::mem::replace(a.as_mut(), JqExpr::Empty));
                    stack.push(std::mem::replace(b.as_mut(), JqExpr::Empty));
                }
                JqExpr::Index(a, _) | JqExpr::Neg(a) => {
                    stack.push(std::mem::replace(a.as_mut(), JqExpr::Empty));
                }
                JqExpr::Slice(a, b, _) => {
                    if let Some(x) = a {
                        stack.push(std::mem::replace(x.as_mut(), JqExpr::Empty));
                    }
                    if let Some(x) = b {
                        stack.push(std::mem::replace(x.as_mut(), JqExpr::Empty));
                    }
                }
                JqExpr::Builtin(_, opt) | JqExpr::ArrayCtor(opt) => {
                    if let Some(x) = opt {
                        stack.push(std::mem::replace(x.as_mut(), JqExpr::Empty));
                    }
                }
                JqExpr::ObjCtor(entries) => {
                    for (k, v) in std::mem::take(entries) {
                        if let JqKey::Dynamic(ke) = k {
                            stack.push(ke);
                        }
                        stack.push(v);
                    }
                }
                JqExpr::IfElse(c, t, e) => {
                    stack.push(std::mem::replace(c.as_mut(), JqExpr::Empty));
                    stack.push(std::mem::replace(t.as_mut(), JqExpr::Empty));
                    stack.push(std::mem::replace(e.as_mut(), JqExpr::Empty));
                }
            }
        }
        let mut stack = Vec::new();
        drain_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            drain_children(&mut node, &mut stack);
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum JqTokKind {
    Dot,
    Ident(String),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Pipe,
    Comma,
    Colon,
    Question,
    LParen,
    RParen,
    LBrack,
    RBrack,
    LBrace,
    RBrace,
    Eq,
    Ne,
    Le,
    Ge,
    Lt,
    Gt,
    Plus,
    Minus,
    Star,
    Slash,
    Alt,
    Percent,
}

#[derive(Clone, Debug)]
struct JqTok {
    kind: JqTokKind,
    ws_before: bool,
}

fn tokenize_jq(src: &str) -> Result<Vec<JqTok>, String> {
    let mut toks = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut ws_before = true;

    while i < bytes.len() {
        let ch = src[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            ws_before = true;
            i += ch.len_utf8();
            continue;
        }
        if ch == '#' {
            ws_before = true;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        let cur_ws = ws_before;
        ws_before = false;

        if ch == '"' {
            let start = i;
            i += 1;
            let mut esc = false;
            let mut closed = false;
            while i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                i += c.len_utf8();
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err("jq: unterminated string literal".into());
            }
            let s = serde_json::from_str::<String>(&src[start..i])
                .map_err(|e| format!("jq: invalid string literal: {e}"))?;
            toks.push(JqTok {
                kind: JqTokKind::Str(s),
                ws_before: cur_ws,
            });
            continue;
        }

        if ch.is_ascii_digit() || (ch == '.' && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit())) {
            let start = i;
            let mut is_float = false;
            if ch == '.' {
                is_float = true;
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'.' && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit()) {
                is_float = true;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
                is_float = true;
                i += 1;
                if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                    i += 1;
                }
                if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                    return Err(format!("jq: invalid number literal '{}'", &src[start..i]));
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let num_str = &src[start..i];
            let kind = if is_float {
                let f = num_str
                    .parse::<f64>()
                    .map_err(|_| format!("jq: invalid number '{num_str}'"))?;
                if !f.is_finite() {
                    return Err(format!("jq: non-finite number '{num_str}'"));
                }
                JqTokKind::Float(f)
            } else if let Ok(v) = num_str.parse::<i64>() {
                JqTokKind::Int(v)
            } else if let Ok(v) = num_str.parse::<u64>() {
                JqTokKind::UInt(v)
            } else {
                let f = num_str
                    .parse::<f64>()
                    .map_err(|_| format!("jq: invalid number '{num_str}'"))?;
                if !f.is_finite() {
                    return Err(format!("jq: non-finite number '{num_str}'"));
                }
                JqTokKind::Float(f)
            };
            toks.push(JqTok {
                kind,
                ws_before: cur_ws,
            });
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(JqTok {
                kind: JqTokKind::Ident(src[start..i].to_string()),
                ws_before: cur_ws,
            });
            continue;
        }

        let two = src.get(i..i + 2).unwrap_or("");
        let kind = match two {
            "//" => {
                i += 2;
                JqTokKind::Alt
            }
            "==" => {
                i += 2;
                JqTokKind::Eq
            }
            "!=" => {
                i += 2;
                JqTokKind::Ne
            }
            "<=" => {
                i += 2;
                JqTokKind::Le
            }
            ">=" => {
                i += 2;
                JqTokKind::Ge
            }
            _ => {
                i += ch.len_utf8();
                match ch {
                    '.' => JqTokKind::Dot,
                    '|' => JqTokKind::Pipe,
                    ',' => JqTokKind::Comma,
                    ':' => JqTokKind::Colon,
                    '?' => JqTokKind::Question,
                    '(' => JqTokKind::LParen,
                    ')' => JqTokKind::RParen,
                    '[' => JqTokKind::LBrack,
                    ']' => JqTokKind::RBrack,
                    '{' => JqTokKind::LBrace,
                    '}' => JqTokKind::RBrace,
                    '<' => JqTokKind::Lt,
                    '>' => JqTokKind::Gt,
                    '+' => JqTokKind::Plus,
                    '-' => JqTokKind::Minus,
                    '*' => JqTokKind::Star,
                    '/' => JqTokKind::Slash,
                    '%' => JqTokKind::Percent,
                    other => return Err(format!("jq: unexpected character '{other}'")),
                }
            }
        };
        toks.push(JqTok {
            kind,
            ws_before: cur_ws,
        });
    }
    Ok(toks)
}

struct JqParser {
    toks: Vec<JqTok>,
    pos: usize,
}

impl JqParser {
    fn peek(&self) -> Option<&JqTok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<JqTok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, expected: &JqTokKind) -> bool {
        if self.peek().is_some_and(|t| &t.kind == expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &JqTokKind, msg: &str) -> Result<(), String> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(msg.to_string())
        }
    }

    fn check_height(height: usize) -> Result<usize, String> {
        if height > MAX_JQ_DEPTH {
            Err("jq: filter nesting exceeds maximum depth".into())
        } else {
            Ok(height)
        }
    }

    fn parse_expr(
        &mut self,
        min_bp: u8,
        allow_comma: bool,
        depth: usize,
    ) -> Result<(JqExpr, usize), String> {
        if depth > MAX_JQ_DEPTH {
            return Err("jq: filter nesting exceeds maximum depth".into());
        }
        let (mut lhs, mut lhs_h) = self.parse_prefix(depth)?;

        while let Some(tok) = self.peek() {
            let (l_bp, r_bp, op_name): (u8, u8, &str) = match &tok.kind {
                JqTokKind::Pipe => (1, 2, "|"),
                JqTokKind::Comma if allow_comma => (3, 4, ","),
                JqTokKind::Alt => (6, 5, "//"),
                JqTokKind::Ident(id) if id == "or" => (7, 8, "or"),
                JqTokKind::Ident(id) if id == "and" => (9, 10, "and"),
                JqTokKind::Eq => (11, 12, "=="),
                JqTokKind::Ne => (11, 12, "!="),
                JqTokKind::Lt => (11, 12, "<"),
                JqTokKind::Le => (11, 12, "<="),
                JqTokKind::Gt => (11, 12, ">"),
                JqTokKind::Ge => (11, 12, ">="),
                JqTokKind::Plus => (13, 14, "+"),
                JqTokKind::Minus => (13, 14, "-"),
                JqTokKind::Star => (15, 16, "*"),
                JqTokKind::Slash => (15, 16, "/"),
                JqTokKind::Percent => (15, 16, "%"),
                _ => break,
            };
            if l_bp < min_bp {
                break;
            }
            self.pos += 1;
            let (rhs, rhs_h) = self.parse_expr(r_bp, allow_comma, depth + 1)?;
            lhs_h = Self::check_height(1 + lhs_h.max(rhs_h))?;
            lhs = match op_name {
                "|" => JqExpr::Pipe(Box::new(lhs), Box::new(rhs)),
                "," => JqExpr::Comma(Box::new(lhs), Box::new(rhs)),
                other => JqExpr::BinOp(other.to_string(), Box::new(lhs), Box::new(rhs)),
            };
        }
        Ok((lhs, lhs_h))
    }

    #[inline(never)]
    fn parse_dot(&mut self) -> (JqExpr, usize) {
        let node = if let Some(next_tok) = self.peek() {
            if !next_tok.ws_before {
                match &next_tok.kind {
                    JqTokKind::Ident(name) | JqTokKind::Str(name) => {
                        let name = name.clone();
                        self.pos += 1;
                        let opt = self.eat(&JqTokKind::Question);
                        JqExpr::Field(name, opt)
                    }
                    _ => JqExpr::Identity,
                }
            } else {
                JqExpr::Identity
            }
        } else {
            JqExpr::Identity
        };
        (node, 1)
    }

    #[inline(never)]
    fn parse_neg(&mut self, depth: usize) -> Result<(JqExpr, usize), String> {
        let (rhs, rhs_h) = self.parse_expr(17, true, depth + 1)?;
        match rhs {
            JqExpr::Literal(Value::Number(ref n)) => {
                if n.as_u64() == Some((i64::MAX as u64) + 1) {
                    Ok((JqExpr::Literal(Value::Number(Number::from(i64::MIN))), 1))
                } else if let Some(iv) = n.as_i64().and_then(|x| x.checked_neg()) {
                    Ok((JqExpr::Literal(Value::Number(Number::from(iv))), 1))
                } else if let Some(fv) = n.as_f64().and_then(|x| Number::from_f64(-x)) {
                    Ok((JqExpr::Literal(Value::Number(fv)), 1))
                } else {
                    Ok((JqExpr::Neg(Box::new(rhs)), Self::check_height(1 + rhs_h)?))
                }
            }
            other => Ok((JqExpr::Neg(Box::new(other)), Self::check_height(1 + rhs_h)?)),
        }
    }

    #[inline(never)]
    fn parse_array_ctor(&mut self, depth: usize) -> Result<(JqExpr, usize), String> {
        if self.eat(&JqTokKind::RBrack) {
            Ok((JqExpr::ArrayCtor(None), 1))
        } else {
            let (inner, inner_h) = self.parse_expr(0, true, depth + 1)?;
            self.expect(&JqTokKind::RBrack, "jq: unmatched '['")?;
            Ok((
                JqExpr::ArrayCtor(Some(Box::new(inner))),
                Self::check_height(1 + inner_h)?,
            ))
        }
    }

    #[inline(never)]
    fn parse_obj_ctor(&mut self, depth: usize) -> Result<(JqExpr, usize), String> {
        let mut entries = Vec::new();
        let mut max_child_h = 0usize;
        if !self.eat(&JqTokKind::RBrace) {
            loop {
                let key_tok = self.next().ok_or_else(|| "jq: unmatched '{'".to_string())?;
                let entry = match key_tok.kind {
                    JqTokKind::LParen => {
                        let (k_expr, k_h) = self.parse_expr(0, true, depth + 1)?;
                        self.expect(&JqTokKind::RParen, "jq: unmatched '(' in object key")?;
                        self.expect(&JqTokKind::Colon, "jq: expected ':' after dynamic object key")?;
                        let (v_expr, v_h) = self.parse_expr(0, false, depth + 1)?;
                        max_child_h = max_child_h.max(k_h).max(v_h);
                        (JqKey::Dynamic(k_expr), v_expr)
                    }
                    JqTokKind::Ident(name) | JqTokKind::Str(name) => {
                        if self.eat(&JqTokKind::Colon) {
                            let (v_expr, v_h) = self.parse_expr(0, false, depth + 1)?;
                            max_child_h = max_child_h.max(v_h);
                            (JqKey::Static(name), v_expr)
                        } else {
                            max_child_h = max_child_h.max(1);
                            (JqKey::Static(name.clone()), JqExpr::Field(name, false))
                        }
                    }
                    _ => return Err("jq: expected object key".into()),
                };
                entries.push(entry);
                if self.eat(&JqTokKind::Comma) {
                    continue;
                }
                self.expect(&JqTokKind::RBrace, "jq: expected '}' or ',' in object")?;
                break;
            }
        }
        let h = if entries.is_empty() {
            1
        } else {
            Self::check_height(1 + max_child_h)?
        };
        Ok((JqExpr::ObjCtor(entries), h))
    }

    #[inline(never)]
    fn parse_if_expr(&mut self, depth: usize) -> Result<(JqExpr, usize), String> {
        let mut branches: Vec<(JqExpr, usize, JqExpr, usize)> = Vec::new();
        loop {
            if branches.len() >= MAX_JQ_DEPTH {
                return Err("jq: filter nesting exceeds maximum depth".into());
            }
            let (cond, c_h) = self.parse_expr(0, true, depth + 1)?;
            match self.next() {
                Some(t) if matches!(&t.kind, JqTokKind::Ident(s) if s == "then") => {}
                _ => return Err("jq: expected 'then' in if expression".to_string()),
            }
            let (then_br, t_h) = self.parse_expr(0, true, depth + 1)?;
            branches.push((cond, c_h, then_br, t_h));
            if self.peek().is_some_and(|t| matches!(&t.kind, JqTokKind::Ident(s) if s == "elif")) {
                self.pos += 1;
                continue;
            }
            break;
        }
        let (mut acc, mut acc_h) = if self
            .peek()
            .is_some_and(|t| matches!(&t.kind, JqTokKind::Ident(s) if s == "else"))
        {
            self.pos += 1;
            self.parse_expr(0, true, depth + 1)?
        } else {
            (JqExpr::Identity, 1)
        };
        match self.next() {
            Some(t) if matches!(&t.kind, JqTokKind::Ident(s) if s == "end") => {}
            _ => return Err("jq: expected 'end' to close if expression".to_string()),
        }
        for (c, c_h, t, t_h) in branches.into_iter().rev() {
            acc_h = Self::check_height(1 + c_h.max(t_h).max(acc_h))?;
            acc = JqExpr::IfElse(Box::new(c), Box::new(t), Box::new(acc));
        }
        Ok((acc, acc_h))
    }

    #[inline(never)]
    fn parse_ident_expr(&mut self, name: String, depth: usize) -> Result<(JqExpr, usize), String> {
        match name.as_str() {
            "null" => Ok((JqExpr::Literal(Value::Null), 1)),
            "true" => Ok((JqExpr::Literal(Value::Bool(true)), 1)),
            "false" => Ok((JqExpr::Literal(Value::Bool(false)), 1)),
            "empty" => Ok((JqExpr::Empty, 1)),
            "if" => self.parse_if_expr(depth),
            "length" | "keys" | "keys_unsorted" | "values" | "type" | "reverse" | "unique"
            | "add" | "min" | "max" | "flatten" | "to_entries" | "from_entries"
            | "tonumber" | "tostring" | "not" | "sort" | "ascii_downcase" | "ascii_upcase" => {
                Ok((JqExpr::Builtin(name, None), 1))
            }
            "first" | "last" | "any" | "all" => {
                if self.eat(&JqTokKind::LParen) {
                    let (arg, arg_h) = self.parse_expr(0, true, depth + 1)?;
                    self.expect(&JqTokKind::RParen, &format!("jq: unmatched '(' in '{name}'"))?;
                    Ok((
                        JqExpr::Builtin(name, Some(Box::new(arg))),
                        Self::check_height(1 + arg_h)?,
                    ))
                } else {
                    Ok((JqExpr::Builtin(name, None), 1))
                }
            }
            "select" | "map" | "sort_by" | "group_by" | "has" | "contains"
            | "startswith" | "endswith" | "test" | "split" | "join" => {
                self.expect(&JqTokKind::LParen, &format!("jq: '{name}' requires '(...)' argument"))?;
                let (arg, arg_h) = self.parse_expr(0, true, depth + 1)?;
                self.expect(&JqTokKind::RParen, &format!("jq: unmatched '(' in '{name}'"))?;
                Ok((
                    JqExpr::Builtin(name, Some(Box::new(arg))),
                    Self::check_height(1 + arg_h)?,
                ))
            }
            other => Err(format!("jq: unsupported filter '{other}'")),
        }
    }

    #[inline(never)]
    fn parse_postfix_brack(&mut self, depth: usize) -> Result<(JqExpr, usize), String> {
        if self.eat(&JqTokKind::RBrack) {
            let opt = self.eat(&JqTokKind::Question);
            Ok((JqExpr::Iter(opt), 1))
        } else if self.eat(&JqTokKind::Colon) {
            let (end_e, end_h) = if self.peek().is_some_and(|t| t.kind == JqTokKind::RBrack) {
                (None, 0)
            } else {
                let (e, h) = self.parse_expr(0, true, depth + 1)?;
                (Some(Box::new(e)), h)
            };
            self.expect(&JqTokKind::RBrack, "jq: unmatched '['")?;
            let opt = self.eat(&JqTokKind::Question);
            Ok((JqExpr::Slice(None, end_e, opt), Self::check_height(1 + end_h)?))
        } else {
            let (idx_e, idx_h) = self.parse_expr(0, true, depth + 1)?;
            if self.eat(&JqTokKind::Colon) {
                let (end_e, end_h) = if self.peek().is_some_and(|t| t.kind == JqTokKind::RBrack) {
                    (None, 0)
                } else {
                    let (e, h) = self.parse_expr(0, true, depth + 1)?;
                    (Some(Box::new(e)), h)
                };
                self.expect(&JqTokKind::RBrack, "jq: unmatched '['")?;
                let opt = self.eat(&JqTokKind::Question);
                Ok((
                    JqExpr::Slice(Some(Box::new(idx_e)), end_e, opt),
                    Self::check_height(1 + idx_h.max(end_h))?,
                ))
            } else {
                self.expect(&JqTokKind::RBrack, "jq: unmatched '['")?;
                let opt = self.eat(&JqTokKind::Question);
                Ok((JqExpr::Index(Box::new(idx_e), opt), Self::check_height(1 + idx_h)?))
            }
        }
    }

    #[inline(never)]
    fn parse_postfix_dot(&mut self) -> Result<JqExpr, String> {
        let field_tok = self.next().ok_or_else(|| "jq: trailing '.' in path".to_string())?;
        if field_tok.ws_before {
            return Err("jq: unexpected whitespace after '.'".into());
        }
        let name = match field_tok.kind {
            JqTokKind::Ident(n) | JqTokKind::Str(n) => n,
            _ => return Err("jq: expected field name after '.'".into()),
        };
        let opt = self.eat(&JqTokKind::Question);
        Ok(JqExpr::Field(name, opt))
    }

    #[inline(never)]
    fn parse_non_paren(&mut self, depth: usize) -> Result<(JqExpr, usize), String> {
        let tok = self.next().ok_or_else(|| "jq: unexpected end of filter".to_string())?;
        match tok.kind {
            JqTokKind::Dot => Ok(self.parse_dot()),
            JqTokKind::Minus => self.parse_neg(depth),
            JqTokKind::LBrack => self.parse_array_ctor(depth),
            JqTokKind::LBrace => self.parse_obj_ctor(depth),
            JqTokKind::Int(i) => Ok((JqExpr::Literal(Value::Number(Number::from(i))), 1)),
            JqTokKind::UInt(u) => Ok((JqExpr::Literal(Value::Number(Number::from(u))), 1)),
            JqTokKind::Float(f) => {
                let num = Number::from_f64(f).ok_or_else(|| "jq: invalid float".to_string())?;
                Ok((JqExpr::Literal(Value::Number(num)), 1))
            }
            JqTokKind::Str(s) => Ok((JqExpr::Literal(Value::String(s)), 1)),
            JqTokKind::Ident(name) if name == "if" => self.parse_if_expr(depth),
            JqTokKind::Ident(name) => self.parse_ident_expr(name, depth),
            _ => Err("jq: syntax error in filter".into()),
        }
    }

    #[inline(never)]
    fn parse_postfix_loop(
        &mut self,
        mut expr: JqExpr,
        mut expr_h: usize,
        depth: usize,
    ) -> Result<(JqExpr, usize), String> {
        // Postfix chaining: `[...]`, `.field`, `.field?`, `[]?`
        while let Some(next_tok) = self.peek() {
            match &next_tok.kind {
                JqTokKind::LBrack => {
                    self.pos += 1;
                    let (stage, stage_h) = self.parse_postfix_brack(depth)?;
                    if matches!(expr, JqExpr::Identity) {
                        expr = stage;
                        expr_h = stage_h;
                    } else {
                        expr_h = Self::check_height(1 + expr_h.max(stage_h))?;
                        expr = JqExpr::Pipe(Box::new(expr), Box::new(stage));
                    }
                }
                JqTokKind::Dot if !next_tok.ws_before => {
                    self.pos += 1;
                    let stage = self.parse_postfix_dot()?;
                    if matches!(expr, JqExpr::Identity) {
                        expr = stage;
                        expr_h = 1;
                    } else {
                        expr_h = Self::check_height(1 + expr_h.max(1))?;
                        expr = JqExpr::Pipe(Box::new(expr), Box::new(stage));
                    }
                }
                _ => break,
            }
        }
        Ok((expr, expr_h))
    }

    fn parse_prefix(&mut self, depth: usize) -> Result<(JqExpr, usize), String> {
        if depth > MAX_JQ_DEPTH {
            return Err("jq: filter nesting exceeds maximum depth".into());
        }
        let (expr, expr_h) = if self.eat(&JqTokKind::LParen) {
            let inner = self.parse_expr(0, true, depth + 1)?;
            self.expect(&JqTokKind::RParen, "jq: unmatched '('")?;
            inner
        } else {
            self.parse_non_paren(depth)?
        };
        if matches!(
            self.peek(),
            Some(t) if t.kind == JqTokKind::LBrack || (t.kind == JqTokKind::Dot && !t.ws_before)
        ) {
            self.parse_postfix_loop(expr, expr_h, depth)
        } else {
            Ok((expr, expr_h))
        }
    }
}

fn parse_jq_expr(raw: &str) -> Result<JqExpr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("jq: empty filter".into());
    }
    let toks = tokenize_jq(trimmed)?;
    if toks.is_empty() {
        return Err("jq: empty filter".into());
    }
    let mut parser = JqParser { toks, pos: 0 };
    let (expr, _height) = parser.parse_expr(0, true, 0)?;
    if parser.pos < parser.toks.len() {
        return Err("jq: unexpected trailing tokens in filter".into());
    }
    Ok(expr)
}

fn jq_truthy(v: &Value) -> bool {
    !matches!(v, Value::Null | Value::Bool(false))
}

fn jq_num_to_i128(n: &Number) -> Option<i128> {
    if let Some(i) = n.as_i64() {
        Some(i as i128)
    } else {
        n.as_u64().map(|u| u as i128)
    }
}

fn jq_i128_to_number(v: i128) -> Value {
    if let Ok(i) = i64::try_from(v) {
        Value::Number(Number::from(i))
    } else if let Ok(u) = u64::try_from(v) {
        Value::Number(Number::from(u))
    } else {
        Number::from_f64(v as f64)
            .map(Value::Number)
            .unwrap_or(Value::Null)
    }
}

fn jq_cmp_int_f64(iv: i128, f: f64) -> std::cmp::Ordering {
    if f.is_nan() {
        return std::cmp::Ordering::Greater;
    }
    if f.is_infinite() {
        return if f.is_sign_positive() {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        };
    }
    // Exact integer range of i128 covered by f64 bounds [-2^63, 2^64)
    if f < -9223372036854775808.0 {
        return std::cmp::Ordering::Greater;
    }
    if f >= 18446744073709551616.0 {
        return std::cmp::Ordering::Less;
    }
    let fl = f.floor() as i128;
    if f.fract() == 0.0 {
        iv.cmp(&fl)
    } else if iv <= fl {
        std::cmp::Ordering::Less
    } else {
        std::cmp::Ordering::Greater
    }
}

fn jq_num_cmp(x: &Number, y: &Number) -> std::cmp::Ordering {
    match (jq_num_to_i128(x), jq_num_to_i128(y)) {
        (Some(ix), Some(iy)) => ix.cmp(&iy),
        (Some(ix), None) => jq_cmp_int_f64(ix, y.as_f64().unwrap_or(0.0)),
        (None, Some(iy)) => jq_cmp_int_f64(iy, x.as_f64().unwrap_or(0.0)).reverse(),
        (None, None) => x
            .as_f64()
            .unwrap_or(0.0)
            .total_cmp(&y.as_f64().unwrap_or(0.0)),
    }
}

fn jq_num_eq(x: &Number, y: &Number) -> bool {
    match (jq_num_to_i128(x), jq_num_to_i128(y)) {
        (Some(ix), Some(iy)) => ix == iy,
        (Some(ix), None) => {
            let f = y.as_f64().unwrap_or(f64::NAN);
            !f.is_nan() && jq_cmp_int_f64(ix, f) == std::cmp::Ordering::Equal
        }
        (None, Some(iy)) => {
            let f = x.as_f64().unwrap_or(f64::NAN);
            !f.is_nan() && jq_cmp_int_f64(iy, f) == std::cmp::Ordering::Equal
        }
        (None, None) => x.as_f64().unwrap_or(f64::NAN) == y.as_f64().unwrap_or(f64::NAN),
    }
}

fn jq_type_rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::Number(_) => 2,
        Value::String(_) => 3,
        Value::Array(_) => 4,
        Value::Object(_) => 5,
    }
}

fn jq_val_cmp(a: &Value, b: &Value) -> std::cmp::Ordering {
    let rank_ord = jq_type_rank(a).cmp(&jq_type_rank(b));
    if rank_ord != std::cmp::Ordering::Equal {
        return rank_ord;
    }
    match (a, b) {
        (Value::Null, Value::Null) => std::cmp::Ordering::Equal,
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Number(x), Value::Number(y)) => jq_num_cmp(x, y),
        (Value::String(x), Value::String(y)) => x.cmp(y),
        (Value::Array(ax), Value::Array(ay)) => {
            for (x, y) in ax.iter().zip(ay.iter()) {
                let ord = jq_val_cmp(x, y);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            ax.len().cmp(&ay.len())
        }
        (Value::Object(ox), Value::Object(oy)) => {
            let mut kx: Vec<&str> = ox.keys().map(String::as_str).collect();
            let mut ky: Vec<&str> = oy.keys().map(String::as_str).collect();
            kx.sort_unstable();
            ky.sort_unstable();
            let key_ord = kx.cmp(&ky);
            if key_ord != std::cmp::Ordering::Equal {
                return key_ord;
            }
            for k in kx {
                let ord = jq_val_cmp(&ox[k], &oy[k]);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            std::cmp::Ordering::Equal
        }
        _ => std::cmp::Ordering::Equal,
    }
}

fn jq_get_or_compile_regex(pat: &str) -> Option<std::sync::Arc<grep_regex::RegexMatcher>> {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::sync::Arc;

    const MAX_JQ_REGEX_CACHE: usize = 64;
    thread_local! {
        static JQ_REGEX_CACHE: RefCell<VecDeque<(String, Arc<grep_regex::RegexMatcher>)>> =
            const { RefCell::new(VecDeque::new()) };
    }

    if let Some(hit) = JQ_REGEX_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some(pos) = cache.iter().position(|(k, _)| k == pat) {
            let entry = cache.remove(pos)?;
            let rm = Arc::clone(&entry.1);
            cache.push_back(entry);
            Some(rm)
        } else {
            None
        }
    }) {
        return Some(hit);
    }

    let compiled = Arc::new(RegexMatcherBuilder::new().build(pat).ok()?);
    JQ_REGEX_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= MAX_JQ_REGEX_CACHE {
            cache.pop_front();
        }
        cache.push_back((pat.to_string(), Arc::clone(&compiled)));
    });
    Some(compiled)
}

fn jq_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => jq_num_eq(x, y),
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(ax), Value::Array(ay)) => {
            ax.len() == ay.len() && ax.iter().zip(ay.iter()).all(|(x, y)| jq_eq(x, y))
        }
        (Value::Object(ox), Value::Object(oy)) => {
            ox.len() == oy.len()
                && ox
                    .iter()
                    .all(|(k, vx)| oy.get(k).is_some_and(|vy| jq_eq(vx, vy)))
        }
        _ => false,
    }
}

fn jq_contains(hay: &Value, needle: &Value) -> bool {
    match (hay, needle) {
        (Value::String(h), Value::String(n)) => h.contains(n.as_str()),
        (Value::Array(ha), Value::Array(na)) => na
            .iter()
            .all(|n_elem| ha.iter().any(|h_elem| jq_contains(h_elem, n_elem))),
        (Value::Object(ho), Value::Object(no)) => no
            .iter()
            .all(|(k, nv)| ho.get(k).is_some_and(|hv| jq_contains(hv, nv))),
        _ => jq_eq(hay, needle),
    }
}

fn jq_eval_binop(op: &str, lv: &Value, rv: &Value) -> Result<Value, String> {
    match op {
        "==" => Ok(Value::Bool(jq_eq(lv, rv))),
        "!=" => Ok(Value::Bool(!jq_eq(lv, rv))),
        "<" => Ok(Value::Bool(jq_val_cmp(lv, rv) == std::cmp::Ordering::Less)),
        "<=" => Ok(Value::Bool(jq_val_cmp(lv, rv) != std::cmp::Ordering::Greater)),
        ">" => Ok(Value::Bool(jq_val_cmp(lv, rv) == std::cmp::Ordering::Greater)),
        ">=" => Ok(Value::Bool(jq_val_cmp(lv, rv) != std::cmp::Ordering::Less)),
        "+" => match (lv, rv) {
            (Value::Number(a), Value::Number(b)) => {
                if let (Some(ia), Some(ib)) = (jq_num_to_i128(a), jq_num_to_i128(b)) {
                    if let Some(s) = ia.checked_add(ib) {
                        return Ok(jq_i128_to_number(s));
                    }
                }
                Ok(Number::from_f64(a.as_f64().unwrap_or(0.0) + b.as_f64().unwrap_or(0.0))
                    .map(Value::Number)
                    .unwrap_or(Value::Null))
            }
            (Value::String(a), Value::String(b)) => Ok(Value::String(format!("{a}{b}"))),
            (Value::Array(a), Value::Array(b)) => {
                let mut c = a.clone();
                c.extend(b.clone());
                Ok(Value::Array(c))
            }
            (Value::Object(a), Value::Object(b)) => {
                let mut c = a.clone();
                for (k, v) in b {
                    c.insert(k.clone(), v.clone());
                }
                Ok(Value::Object(c))
            }
            (Value::Null, x) | (x, Value::Null) => Ok(x.clone()),
            _ => Err(format!(
                "jq: {} and {} cannot be added",
                jq_type_name(lv),
                jq_type_name(rv)
            )),
        },
        "-" => match (lv, rv) {
            (Value::Number(a), Value::Number(b)) => {
                if let (Some(ia), Some(ib)) = (jq_num_to_i128(a), jq_num_to_i128(b)) {
                    if let Some(s) = ia.checked_sub(ib) {
                        return Ok(jq_i128_to_number(s));
                    }
                }
                Ok(Number::from_f64(a.as_f64().unwrap_or(0.0) - b.as_f64().unwrap_or(0.0))
                    .map(Value::Number)
                    .unwrap_or(Value::Null))
            }
            (Value::Array(a), Value::Array(b)) => Ok(Value::Array(
                a.iter()
                    .filter(|x| !b.iter().any(|y| jq_eq(x, y)))
                    .cloned()
                    .collect(),
            )),
            _ => Err(format!(
                "jq: {} and {} cannot be subtracted",
                jq_type_name(lv),
                jq_type_name(rv)
            )),
        },
        "*" => match (lv, rv) {
            (Value::Number(a), Value::Number(b)) => {
                if let (Some(ia), Some(ib)) = (jq_num_to_i128(a), jq_num_to_i128(b)) {
                    if let Some(s) = ia.checked_mul(ib) {
                        return Ok(jq_i128_to_number(s));
                    }
                }
                Ok(Number::from_f64(a.as_f64().unwrap_or(0.0) * b.as_f64().unwrap_or(0.0))
                    .map(Value::Number)
                    .unwrap_or(Value::Null))
            }
            (Value::String(s), Value::Number(n)) | (Value::Number(n), Value::String(s)) => {
                let count = n.as_i64().unwrap_or(0);
                if count <= 0 {
                    Ok(Value::Null)
                } else {
                    let reps = (count as usize).min(1_000_000);
                    Ok(Value::String(s.repeat(reps)))
                }
            }
            _ => Err(format!(
                "jq: {} and {} cannot be multiplied",
                jq_type_name(lv),
                jq_type_name(rv)
            )),
        },
        "/" => match (lv, rv) {
            (Value::Number(a), Value::Number(b)) => {
                let d = b.as_f64().unwrap_or(0.0);
                if d == 0.0 {
                    return Err("jq: division by zero".into());
                }
                if let (Some(ia), Some(ib)) = (jq_num_to_i128(a), jq_num_to_i128(b)) {
                    if ib != 0 && ia % ib == 0 {
                        if let Some(q) = ia.checked_div(ib) {
                            return Ok(jq_i128_to_number(q));
                        }
                    }
                }
                Ok(Number::from_f64(a.as_f64().unwrap_or(0.0) / d)
                    .map(Value::Number)
                    .unwrap_or(Value::Null))
            }
            _ => Err(format!(
                "jq: {} and {} cannot be divided",
                jq_type_name(lv),
                jq_type_name(rv)
            )),
        },
        "%" => match (lv, rv) {
            (Value::Number(a), Value::Number(b)) => {
                let ia = a
                    .as_i64()
                    .or_else(|| a.as_f64().map(|f| f as i64))
                    .unwrap_or(0);
                let ib = b
                    .as_i64()
                    .or_else(|| b.as_f64().map(|f| f as i64))
                    .unwrap_or(0);
                if ib == 0 {
                    return Err("jq: modulo by zero".into());
                }
                Ok(Value::Number(Number::from(ia.wrapping_rem(ib))))
            }
            _ => Err(format!(
                "jq: {} and {} cannot be modulo'd",
                jq_type_name(lv),
                jq_type_name(rv)
            )),
        },
        _ => Err(format!("jq: unsupported operator '{op}'")),
    }
}

fn eval_jq(expr: &JqExpr, input: &Value, abort: &AtomicBool) -> Result<Vec<Value>, String> {
    eval_jq_depth(expr, input, 0, abort)
}

fn eval_jq_depth(
    expr: &JqExpr,
    input: &Value,
    depth: usize,
    abort: &AtomicBool,
) -> Result<Vec<Value>, String> {
    if abort.load(Ordering::Relaxed) {
        return Err("jq: aborted".into());
    }
    if depth > MAX_JQ_DEPTH {
        return Err("jq: evaluation exceeded maximum recursion depth".into());
    }
    match expr {
        JqExpr::Identity => Ok(vec![input.clone()]),
        JqExpr::Empty => Ok(Vec::new()),
        JqExpr::Literal(v) => Ok(vec![v.clone()]),
        JqExpr::Neg(sub) => {
            let vals = eval_jq_depth(sub, input, depth + 1, abort)?;
            let mut out = Vec::with_capacity(vals.len());
            for v in vals {
                match v {
                    Value::Number(n) => {
                        if n.as_u64() == Some((i64::MAX as u64) + 1) {
                            out.push(Value::Number(Number::from(i64::MIN)));
                        } else if let Some(iv) = n.as_i64().and_then(|x| x.checked_neg()) {
                            out.push(Value::Number(Number::from(iv)));
                        } else if let Some(fv) = n.as_f64().and_then(|x| Number::from_f64(-x)) {
                            out.push(Value::Number(fv));
                        } else {
                            out.push(Value::Null);
                        }
                    }
                    other => {
                        return Err(format!("jq: {} cannot be negated", jq_type_name(&other)));
                    }
                }
            }
            Ok(out)
        }
        JqExpr::Pipe(l, r) => {
            let mid = eval_jq_depth(l, input, depth + 1, abort)?;
            let mut out = Vec::new();
            for m in mid {
                if abort.load(Ordering::Relaxed) {
                    return Err("jq: aborted".into());
                }
                out.append(&mut eval_jq_depth(r, &m, depth + 1, abort)?);
            }
            Ok(out)
        }
        JqExpr::Comma(l, r) => {
            let mut out = eval_jq_depth(l, input, depth + 1, abort)?;
            out.append(&mut eval_jq_depth(r, input, depth + 1, abort)?);
            Ok(out)
        }
        JqExpr::Field(name, opt) => match input {
            Value::Object(m) => Ok(vec![m.get(name).cloned().unwrap_or(Value::Null)]),
            Value::Null => Ok(vec![Value::Null]),
            _ if *opt => Ok(Vec::new()),
            _ => Err(format!(
                "jq: cannot index {} with string \"{name}\"",
                jq_type_name(input)
            )),
        },
        JqExpr::Index(idx_expr, opt) => {
            let idxs = eval_jq_depth(idx_expr, input, depth + 1, abort)?;
            let mut out = Vec::with_capacity(idxs.len());
            for k in idxs {
                match (input, &k) {
                    (Value::Array(arr), Value::Number(n)) => {
                        let Some(idx) = n.as_i64().map(|x| x as isize) else {
                            if *opt {
                                continue;
                            }
                            return Err("jq: invalid array index".into());
                        };
                        let len = arr.len() as isize;
                        let norm = if idx < 0 { len + idx } else { idx };
                        if norm >= 0 && (norm as usize) < arr.len() {
                            out.push(arr[norm as usize].clone());
                        } else {
                            out.push(Value::Null);
                        }
                    }
                    (Value::Object(m), Value::String(s)) => {
                        out.push(m.get(s).cloned().unwrap_or(Value::Null));
                    }
                    (Value::Null, _) => out.push(Value::Null),
                    _ if *opt => {}
                    _ => {
                        return Err(format!(
                            "jq: cannot index {} with {}",
                            jq_type_name(input),
                            jq_type_name(&k)
                        ));
                    }
                }
            }
            Ok(out)
        }
        JqExpr::Slice(s_expr, e_expr, opt) => {
            let s = match s_expr {
                Some(se) => {
                    let vals = eval_jq_depth(se, input, depth + 1, abort)?;
                    let Some(v) = vals.into_iter().next() else {
                        return Ok(Vec::new());
                    };
                    match v {
                        Value::Null => None,
                        Value::Number(n) => Some(
                            n.as_i64()
                                .map(|x| x as isize)
                                .ok_or_else(|| "jq: bad slice index".to_string())?,
                        ),
                        _ if *opt => return Ok(Vec::new()),
                        _ => return Err("jq: slice bounds must be integers".into()),
                    }
                }
                None => None,
            };
            let e = match e_expr {
                Some(ee) => {
                    let vals = eval_jq_depth(ee, input, depth + 1, abort)?;
                    let Some(v) = vals.into_iter().next() else {
                        return Ok(Vec::new());
                    };
                    match v {
                        Value::Null => None,
                        Value::Number(n) => Some(
                            n.as_i64()
                                .map(|x| x as isize)
                                .ok_or_else(|| "jq: bad slice index".to_string())?,
                        ),
                        _ if *opt => return Ok(Vec::new()),
                        _ => return Err("jq: slice bounds must be integers".into()),
                    }
                }
                None => None,
            };
            match input {
                Value::Array(arr) => {
                    let len = arr.len() as isize;
                    let a = s
                        .map(|x| if x < 0 { (len + x).max(0) } else { x.min(len) })
                        .unwrap_or(0) as usize;
                    let b = e
                        .map(|x| if x < 0 { (len + x).max(0) } else { x.min(len) })
                        .unwrap_or(len) as usize;
                    Ok(vec![Value::Array(if a < b {
                        arr[a..b].to_vec()
                    } else {
                        Vec::new()
                    })])
                }
                Value::String(st) => {
                    let chars: Vec<char> = st.chars().collect();
                    let len = chars.len() as isize;
                    let a = s
                        .map(|x| if x < 0 { (len + x).max(0) } else { x.min(len) })
                        .unwrap_or(0) as usize;
                    let b = e
                        .map(|x| if x < 0 { (len + x).max(0) } else { x.min(len) })
                        .unwrap_or(len) as usize;
                    let sub: String = if a < b {
                        chars[a..b].iter().collect()
                    } else {
                        String::new()
                    };
                    Ok(vec![Value::String(sub)])
                }
                Value::Null => Ok(vec![Value::Null]),
                _ if *opt => Ok(Vec::new()),
                _ => Err(format!("jq: cannot slice {}", jq_type_name(input))),
            }
        }
        JqExpr::Iter(opt) => match input {
            Value::Array(arr) => Ok(arr.clone()),
            Value::Object(m) => Ok(m.values().cloned().collect()),
            _ if *opt => Ok(Vec::new()),
            _ => Err(format!("jq: cannot iterate over {}", jq_type_name(input))),
        },
        JqExpr::ArrayCtor(inner) => {
            let Some(sub) = inner else {
                return Ok(vec![Value::Array(Vec::new())]);
            };
            Ok(vec![Value::Array(eval_jq_depth(sub, input, depth + 1, abort)?)])
        }
        JqExpr::ObjCtor(fields) => {
            let mut objs: Vec<Map<String, Value>> = vec![Map::new()];
            for (k, v_expr) in fields {
                let key_strs: Vec<String> = match k {
                    JqKey::Static(s) => vec![s.clone()],
                    JqKey::Dynamic(ke) => {
                        let kvals = eval_jq_depth(ke, input, depth + 1, abort)?;
                        let mut ks = Vec::with_capacity(kvals.len());
                        for kv in kvals {
                            match kv {
                                Value::String(s) => ks.push(s),
                                other => {
                                    return Err(format!(
                                        "jq: cannot use {} as object key",
                                        jq_type_name(&other)
                                    ));
                                }
                            }
                        }
                        ks
                    }
                };
                let vals = eval_jq_depth(v_expr, input, depth + 1, abort)?;
                let mut next_objs = Vec::with_capacity(objs.len() * key_strs.len() * vals.len());
                for base in &objs {
                    for ks in &key_strs {
                        for val in &vals {
                            let mut cloned = base.clone();
                            cloned.insert(ks.clone(), val.clone());
                            next_objs.push(cloned);
                        }
                    }
                }
                objs = next_objs;
            }
            Ok(objs.into_iter().map(Value::Object).collect())
        }
        JqExpr::BinOp(op, l, r) => {
            if op == "//" {
                let l_vals = eval_jq_depth(l, input, depth + 1, abort)?;
                let truthy: Vec<Value> = l_vals.into_iter().filter(jq_truthy).collect();
                if !truthy.is_empty() {
                    return Ok(truthy);
                }
                return eval_jq_depth(r, input, depth + 1, abort);
            }
            if op == "and" {
                let l_vals = eval_jq_depth(l, input, depth + 1, abort)?;
                let mut out = Vec::new();
                for lv in l_vals {
                    if !jq_truthy(&lv) {
                        out.push(Value::Bool(false));
                    } else {
                        for rv in eval_jq_depth(r, input, depth + 1, abort)? {
                            out.push(Value::Bool(jq_truthy(&rv)));
                        }
                    }
                }
                return Ok(out);
            }
            if op == "or" {
                let l_vals = eval_jq_depth(l, input, depth + 1, abort)?;
                let mut out = Vec::new();
                for lv in l_vals {
                    if jq_truthy(&lv) {
                        out.push(Value::Bool(true));
                    } else {
                        for rv in eval_jq_depth(r, input, depth + 1, abort)? {
                            out.push(Value::Bool(jq_truthy(&rv)));
                        }
                    }
                }
                return Ok(out);
            }
            let l_vals = eval_jq_depth(l, input, depth + 1, abort)?;
            let r_vals = eval_jq_depth(r, input, depth + 1, abort)?;
            let mut out = Vec::with_capacity(l_vals.len() * r_vals.len());
            for lv in &l_vals {
                for rv in &r_vals {
                    out.push(jq_eval_binop(op, lv, rv)?);
                }
            }
            Ok(out)
        }
        JqExpr::Builtin(name, arg) => match name.as_str() {
            "length" => {
                let n = match input {
                    Value::String(s) => s.chars().count(),
                    Value::Array(a) => a.len(),
                    Value::Object(m) => m.len(),
                    Value::Null => 0,
                    Value::Number(n) => {
                        return Ok(vec![Value::Number(n.clone())]);
                    }
                    _ => return Err(format!("jq: {} has no length", jq_type_name(input))),
                };
                Ok(vec![Value::Number(Number::from(n))])
            }
            "keys" => match input {
                Value::Object(m) => {
                    let mut ks: Vec<String> = m.keys().cloned().collect();
                    ks.sort();
                    Ok(vec![Value::Array(ks.into_iter().map(Value::String).collect())])
                }
                Value::Array(a) => Ok(vec![Value::Array(
                    (0..a.len()).map(|i| Value::Number(Number::from(i))).collect(),
                )]),
                _ => Err("jq: keys requires array or object".into()),
            },
            "keys_unsorted" => match input {
                Value::Object(m) => {
                    Ok(vec![Value::Array(m.keys().cloned().map(Value::String).collect())])
                }
                Value::Array(a) => Ok(vec![Value::Array(
                    (0..a.len()).map(|i| Value::Number(Number::from(i))).collect(),
                )]),
                _ => Err("jq: keys_unsorted requires array or object".into()),
            },
            "values" => Ok(if input.is_null() { Vec::new() } else { vec![input.clone()] }),
            "type" => Ok(vec![Value::String(jq_type_name(input).into())]),
            "not" => Ok(vec![Value::Bool(!jq_truthy(input))]),
            "tostring" => Ok(vec![Value::String(match input {
                Value::String(s) => s.clone(),
                _ => serde_json::to_string(input).unwrap_or_default(),
            })]),
            "tonumber" => match input {
                Value::Number(_) => Ok(vec![input.clone()]),
                Value::String(s) => {
                    let t = s.trim();
                    if let Ok(iv) = t.parse::<i64>() {
                        Ok(vec![Value::Number(Number::from(iv))])
                    } else if let Ok(uv) = t.parse::<u64>() {
                        Ok(vec![Value::Number(Number::from(uv))])
                    } else if let Some(num) = t.parse::<f64>().ok().and_then(Number::from_f64) {
                        Ok(vec![Value::Number(num)])
                    } else {
                        Err(format!("jq: cannot convert '{s}' to number"))
                    }
                }
                _ => Err("jq: tonumber failed".into()),
            },
            "reverse" => match input {
                Value::Array(a) => {
                    let mut r = a.clone();
                    r.reverse();
                    Ok(vec![Value::Array(r)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "sort" => match input {
                Value::Array(a) => {
                    let mut r = a.clone();
                    r.sort_by(jq_val_cmp);
                    Ok(vec![Value::Array(r)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "unique" => match input {
                Value::Array(a) => {
                    let mut r = a.clone();
                    r.sort_by(jq_val_cmp);
                    r.dedup_by(|x, y| jq_eq(x, y));
                    Ok(vec![Value::Array(r)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "flatten" => match input {
                Value::Array(a) => {
                    let mut out = Vec::new();
                    for item in a {
                        if let Value::Array(sub) = item {
                            out.extend(sub.clone());
                        } else {
                            out.push(item.clone());
                        }
                    }
                    Ok(vec![Value::Array(out)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "add" => match input {
                Value::Array(a) => {
                    let mut acc = Value::Null;
                    for item in a {
                        acc = jq_eval_binop("+", &acc, item)?;
                    }
                    Ok(vec![acc])
                }
                _ => Err(format!("jq: cannot iterate over {}", jq_type_name(input))),
            },
            "min" => match input {
                Value::Array(a) => Ok(vec![a
                    .iter()
                    .min_by(|x, y| jq_val_cmp(x, y))
                    .cloned()
                    .unwrap_or(Value::Null)]),
                _ => Ok(vec![Value::Null]),
            },
            "max" => match input {
                Value::Array(a) => Ok(vec![a
                    .iter()
                    .max_by(|x, y| jq_val_cmp(x, y))
                    .cloned()
                    .unwrap_or(Value::Null)]),
                _ => Ok(vec![Value::Null]),
            },
            "to_entries" => match input {
                Value::Object(m) => {
                    let items = m
                        .iter()
                        .map(|(k, v)| {
                            let mut obj = Map::new();
                            obj.insert("key".into(), Value::String(k.clone()));
                            obj.insert("value".into(), v.clone());
                            Value::Object(obj)
                        })
                        .collect();
                    Ok(vec![Value::Array(items)])
                }
                _ => Err("jq: to_entries requires object".into()),
            },
            "from_entries" => match input {
                Value::Array(a) => {
                    let mut m = Map::new();
                    for item in a {
                        if let Value::Object(obj) = item {
                            let k = obj
                                .get("key")
                                .or_else(|| obj.get("name"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let v = obj.get("value").cloned().unwrap_or(Value::Null);
                            m.insert(k.to_string(), v);
                        }
                    }
                    Ok(vec![Value::Object(m)])
                }
                _ => Err("jq: from_entries requires array".into()),
            },
            "select" => {
                let Some(cond) = arg else {
                    return Ok(vec![input.clone()]);
                };
                let conds = eval_jq_depth(cond, input, depth + 1, abort)?;
                let mut out = Vec::new();
                for v in conds {
                    if jq_truthy(&v) {
                        out.push(input.clone());
                    }
                }
                Ok(out)
            }
            "map" => {
                let Some(sub) = arg else {
                    return Ok(vec![input.clone()]);
                };
                let Value::Array(arr) = input else {
                    return Err("jq: map requires array".into());
                };
                let mut out = Vec::new();
                for item in arr {
                    if abort.load(Ordering::Relaxed) {
                        return Err("jq: aborted".into());
                    }
                    out.append(&mut eval_jq_depth(sub, item, depth + 1, abort)?);
                }
                Ok(vec![Value::Array(out)])
            }
            "sort_by" => {
                let Some(sub) = arg else {
                    return Ok(vec![input.clone()]);
                };
                let Value::Array(arr) = input else {
                    return Err("jq: sort_by requires array".into());
                };
                let mut keyed: Vec<(Value, Value)> = Vec::with_capacity(arr.len());
                for item in arr {
                    if abort.load(Ordering::Relaxed) {
                        return Err("jq: aborted".into());
                    }
                    let k = eval_jq_depth(sub, item, depth + 1, abort)?
                        .into_iter()
                        .next()
                        .unwrap_or(Value::Null);
                    keyed.push((k, item.clone()));
                }
                keyed.sort_by(|a, b| jq_val_cmp(&a.0, &b.0));
                Ok(vec![Value::Array(keyed.into_iter().map(|p| p.1).collect())])
            }
            "group_by" => {
                let Some(sub) = arg else {
                    return Ok(vec![input.clone()]);
                };
                let Value::Array(arr) = input else {
                    return Err("jq: group_by requires array".into());
                };
                let mut keyed: Vec<(Value, Value)> = Vec::with_capacity(arr.len());
                for item in arr {
                    if abort.load(Ordering::Relaxed) {
                        return Err("jq: aborted".into());
                    }
                    let k = eval_jq_depth(sub, item, depth + 1, abort)?
                        .into_iter()
                        .next()
                        .unwrap_or(Value::Null);
                    keyed.push((k, item.clone()));
                }
                keyed.sort_by(|a, b| jq_val_cmp(&a.0, &b.0));
                let mut groups: Vec<Value> = Vec::new();
                let mut cur_key: Option<Value> = None;
                let mut cur_group: Vec<Value> = Vec::new();
                for (k, item) in keyed {
                    if cur_key.as_ref().is_some_and(|ck| jq_eq(ck, &k)) {
                        cur_group.push(item);
                    } else {
                        if !cur_group.is_empty() {
                            groups.push(Value::Array(std::mem::take(&mut cur_group)));
                        }
                        cur_key = Some(k);
                        cur_group.push(item);
                    }
                }
                if !cur_group.is_empty() {
                    groups.push(Value::Array(cur_group));
                }
                Ok(vec![Value::Array(groups)])
            }
            "has" => {
                let Some(sub) = arg else {
                    return Ok(vec![Value::Bool(false)]);
                };
                let ks = eval_jq_depth(sub, input, depth + 1, abort)?;
                let mut out = Vec::with_capacity(ks.len());
                for k in ks {
                    let res = match (input, &k) {
                        (Value::Object(m), Value::String(s)) => m.contains_key(s),
                        (Value::Array(a), Value::Number(n)) => n
                            .as_u64()
                            .and_then(|u| usize::try_from(u).ok())
                            .is_some_and(|idx| idx < a.len()),
                        _ => false,
                    };
                    out.push(Value::Bool(res));
                }
                Ok(out)
            }
            "contains" | "startswith" | "endswith" | "test" => {
                let Some(sub) = arg else {
                    return Ok(vec![Value::Bool(false)]);
                };
                let needles = eval_jq_depth(sub, input, depth + 1, abort)?;
                let mut out = Vec::with_capacity(needles.len());
                for needle in needles {
                    if name == "contains" {
                        out.push(Value::Bool(jq_contains(input, &needle)));
                        continue;
                    }
                    let hay = input.as_str().unwrap_or("");
                    let nd = needle.as_str().unwrap_or("");
                    let ok = match name.as_str() {
                        "startswith" => hay.starts_with(nd),
                        "endswith" => hay.ends_with(nd),
                        "test" => jq_get_or_compile_regex(nd)
                            .and_then(|rm| rm.is_match(hay.as_bytes()).ok())
                            .unwrap_or(false),
                        _ => false,
                    };
                    out.push(Value::Bool(ok));
                }
                Ok(out)
            }
            "ascii_downcase" | "ascii_upcase" => match input {
                Value::String(s) => Ok(vec![Value::String(if name == "ascii_downcase" {
                    s.to_ascii_lowercase()
                } else {
                    s.to_ascii_uppercase()
                })]),
                _ => Err(format!("jq: {name} requires string, got {}", jq_type_name(input))),
            },
            "first" | "last" => {
                let is_first = name == "first";
                if let Some(sub) = arg {
                    let mut iter = eval_jq_depth(sub, input, depth + 1, abort)?.into_iter();
                    let picked = if is_first { iter.next() } else { iter.last() };
                    Ok(picked.into_iter().collect())
                } else if let Value::Array(arr) = input {
                    let picked = if is_first { arr.first() } else { arr.last() };
                    Ok(vec![picked.cloned().unwrap_or(Value::Null)])
                } else {
                    Err(format!("jq: {name} requires array, got {}", jq_type_name(input)))
                }
            }
            "split" | "join" => {
                let Some(sub) = arg else {
                    return Err(format!("jq: {name} requires separator argument"));
                };
                let seps: Vec<String> = eval_jq_depth(sub, input, depth + 1, abort)?
                    .into_iter()
                    .map(|v| match v {
                        Value::String(s) => Ok(s),
                        _ => Err(format!("jq: {name} separator must be a string")),
                    })
                    .collect::<Result<_, _>>()?;
                if name == "split" {
                    let Value::String(s) = input else {
                        return Err(format!("jq: split requires string input, got {}", jq_type_name(input)));
                    };
                    Ok(seps
                        .into_iter()
                        .map(|sep| {
                            let parts: Vec<Value> = if sep.is_empty() {
                                s.chars().map(|c| Value::String(c.to_string())).collect()
                            } else {
                                s.split(&sep).map(|p| Value::String(p.to_string())).collect()
                            };
                            Value::Array(parts)
                        })
                        .collect())
                } else {
                    let Value::Array(arr) = input else {
                        return Err(format!("jq: join requires array input, got {}", jq_type_name(input)));
                    };
                    let pieces: Vec<String> = arr
                        .iter()
                        .map(|item| match item {
                            Value::Null => Ok(String::new()),
                            Value::String(s) => Ok(s.clone()),
                            Value::Bool(b) => Ok(b.to_string()),
                            Value::Number(n) => Ok(n.to_string()),
                            other => Err(format!("jq: cannot join {} element", jq_type_name(other))),
                        })
                        .collect::<Result<_, _>>()?;
                    Ok(seps
                        .into_iter()
                        .map(|sep| Value::String(pieces.join(&sep)))
                        .collect())
                }
            }
            "any" | "all" => {
                let Value::Array(arr) = input else {
                    return Err(format!(
                        "jq: {name} requires array input, got {}",
                        jq_type_name(input)
                    ));
                };
                let is_any = name == "any";
                let mut result = !is_any;
                if let Some(sub) = arg {
                    for item in arr {
                        let vals = eval_jq_depth(sub, item, depth + 1, abort)?;
                        let truthy = vals.iter().any(jq_truthy);
                        if is_any && truthy {
                            result = true;
                            break;
                        }
                        if !is_any && !truthy {
                            result = false;
                            break;
                        }
                    }
                } else {
                    result = if is_any {
                        arr.iter().any(jq_truthy)
                    } else {
                        arr.iter().all(jq_truthy)
                    };
                }
                Ok(vec![Value::Bool(result)])
            }
            _ => Err(format!("jq: unsupported function '{name}'")),
        },
        JqExpr::IfElse(cond, then_br, else_br) => {
            let cond_vals = eval_jq_depth(cond, input, depth + 1, abort)?;
            let mut out = Vec::new();
            for cv in cond_vals {
                let branch = if jq_truthy(&cv) { then_br } else { else_br };
                out.extend(eval_jq_depth(branch, input, depth + 1, abort)?);
            }
            Ok(out)
        }
    }
}

fn jq_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

// ============================================================================
// Built-in: `outline` (multi-language structural code skeleton)
// ============================================================================

pub struct OutlineCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for OutlineCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                let (c, out, err) = run_outline_sync(&args, &cwd, &ctx);
                if !out.is_empty() {
                    let _ = stdout.write_all(out.as_bytes());
                }
                if !err.is_empty() {
                    let _ = stderr.write_all(err.as_bytes());
                }
                c
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn strip_rust_visibility(s: &str) -> &str {
    if let Some(after) = s.strip_prefix("pub(") {
        if let Some(close) = after.find(')') {
            return after[close + 1..].trim_start();
        }
    }
    if let Some(after) = s.strip_prefix("pub") {
        if after.starts_with(char::is_whitespace) {
            return after.trim_start();
        }
    }
    s
}

pub(crate) fn is_outline_line(ext: &str, line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("--") {
        return false;
    }
    let indent = line.len() - trimmed.len();
    match ext {
        "rs" => {
            if indent > 4 {
                return false;
            }
            let after_vis = strip_rust_visibility(trimmed);
            !after_vis.starts_with("use ")
                && (after_vis.starts_with("fn ")
                    || after_vis.starts_with("async fn ")
                    || after_vis.starts_with("unsafe fn ")
                    || after_vis.starts_with("const fn ")
                    || after_vis.starts_with("async unsafe fn ")
                    || after_vis.starts_with("const unsafe fn ")
                    || after_vis.starts_with("extern ")
                    || after_vis.starts_with("struct ")
                    || after_vis.starts_with("enum ")
                    || after_vis.starts_with("trait ")
                    || after_vis.starts_with("unsafe trait ")
                    || after_vis.starts_with("impl ")
                    || after_vis.starts_with("impl<")
                    || after_vis.starts_with("unsafe impl ")
                    || after_vis.starts_with("unsafe impl<")
                    || after_vis.starts_with("mod ")
                    || after_vis.starts_with("const ")
                    || after_vis.starts_with("static ")
                    || after_vis.starts_with("type ")
                    || after_vis.starts_with("macro_rules! "))
        }
        "py" | "pyi" => {
            indent <= 4
                && (trimmed.starts_with("def ")
                    || trimmed.starts_with("async def ")
                    || trimmed.starts_with("class "))
        }
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
            indent <= 4
                && (trimmed.starts_with("export ")
                    || trimmed.starts_with("function ")
                    || trimmed.starts_with("async function ")
                    || trimmed.starts_with("class ")
                    || trimmed.starts_with("interface ")
                    || trimmed.starts_with("type ")
                    || trimmed.starts_with("enum ")
                    || trimmed.starts_with("const ") && trimmed.contains("=>"))
        }
        "luau" | "lua" => {
            indent <= 4
                && (trimmed.starts_with("local function ")
                    || trimmed.starts_with("function ")
                    || trimmed.starts_with("export type ")
                    || trimmed.starts_with("type "))
        }
        "go" => {
            indent == 0 && (trimmed.starts_with("func ") || trimmed.starts_with("type "))
        }
        "c" | "cpp" | "cc" | "h" | "hpp" => {
            indent == 0
                && (trimmed.starts_with("class ")
                    || trimmed.starts_with("struct ")
                    || trimmed.starts_with("enum ")
                    || trimmed.starts_with("namespace ")
                    || (!trimmed.starts_with('#') && trimmed.contains('(') && (trimmed.ends_with('{') || trimmed.ends_with(')'))))
        }
        _ => {
            indent == 0
                && (trimmed.starts_with("fn ")
                    || trimmed.starts_with("def ")
                    || trimmed.starts_with("class ")
                    || trimmed.starts_with("function ")
                    || trimmed.starts_with("struct "))
        }
    }
}

pub(crate) fn looks_like_code_symbol(line: &str) -> bool {
    is_outline_line("rs", line)
        || is_outline_line("py", line)
        || is_outline_line("ts", line)
        || is_outline_line("go", line)
        || is_outline_line("luau", line)
}

const OUTLINE_SPECS: &[FlagSpec] = &[
    FlagSpec::usize_range("max_lines", Some('n'), Some("max-lines"), 0, usize::MAX),
    FlagSpec::str("match", None, Some("match")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_outline_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("outline", OUTLINE_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            PosixArgParser::format_usage(
                "outline",
                "[OPTIONS] [PATH...]",
                "Print structural code outlines for source files or directories. With --match REGEX, only matching declaration lines count toward --max-lines.",
                OUTLINE_SPECS,
            ),
            String::new(),
        );
    }
    let max_lines: usize = parsed.last_usize("max_lines").unwrap_or(200);
    let matcher = match parsed.last_str("match") {
        Some(pattern) => match RegexMatcherBuilder::new().build(pattern) {
            Ok(m) => Some(m),
            Err(e) => {
                return (
                    1,
                    String::new(),
                    format!("outline: invalid --match regex: {e}\n"),
                )
            }
        },
        None => None,
    };
    let mut targets = parsed.into_positionals();
    if targets.is_empty() {
        targets.push(".".to_string());
    }

    let mut files = Vec::new();
    let mut skipped_ignored = 0usize;
    for t in &targets {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return (124, String::new(), String::new());
        }
        let full = match ctx.resolve_path(cwd, t, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => return (1, String::new(), format!("{msg}\n")),
        };
        if full.is_file() {
            files.push((full, false));
        } else if full.is_dir() {
            let walk_root = canonicalize_clean(&full).unwrap_or_else(|_| full.clone());
            let roots = [walk_root];
            let walk_cfg = WalkConfig {
                roots: &roots,
                cwd,
                standard_filters: true,
                hidden: false,
                no_ignore: false,
                max_depth: None,
                globs: &[],
                types: &[],
            };
            let outcome = match WorkspaceWalk::collect_files(&walk_cfg, ctx, true, false) {
                Ok(o) => o,
                Err(msg) => return (1, String::new(), format!("outline: {msg}\n")),
            };
            if outcome.aborted {
                return (124, String::new(), String::new());
            }
            skipped_ignored += outcome.skipped_ignored;
            for f in outcome.files {
                files.push((f.abs_path, f.watched));
            }
        } else {
            return (1, String::new(), format!("outline: {t}: not found\n"));
        }
    }
    if skipped_ignored > 0 {
        if let Ok(mut h) = ctx.stats.hint.lock() {
            *h = Some(format!("{skipped_ignored} hidden/ignored skipped"));
        }
    }
    files.sort();

    let mut out = String::new();
    let mut emitted = 0usize;
    let mut truncated = false;
    let cache = workspace_cache::global();
    'files: for (file, watched) in files {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return (124, out, String::new());
        }
        if max_lines > 0 && emitted >= max_lines {
            truncated = true;
            break;
        }
        let bytes = if let Some(b) = watched.then(|| cache.get_cached_bytes(&file)).flatten() {
            if b.len() as u64 > MAX_OUTLINE_FILE_BYTES {
                continue;
            }
            b
        } else {
            if std::fs::metadata(&file).is_ok_and(|m| m.len() > MAX_OUTLINE_FILE_BYTES) {
                continue;
            }
            let Ok(b) = (if watched {
                cache.read_file_for_watched_walk(&file)
            } else {
                cache.read_file_verified(&file)
            }) else {
                continue;
            };
            b
        };
        let ext = file
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if memchr::memchr(0, &bytes[..bytes.len().min(8192)]).is_some() {
            continue;
        }
        let decoded = crate::encoding::decode_bytes_smart(&bytes, ctx.fallback_preference(), true);
        ctx.record_lossy_replacements(decoded.invalid_sequences);
        let text = decoded.text.strip_prefix('\u{feff}').unwrap_or(&decoded.text);
        let disp = format_path_display(cwd, &file);
        for (idx, line) in text.lines().enumerate() {
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return (124, out, String::new());
            }
            if is_outline_line(&ext, line) {
                let sig = line.trim_end().trim_end_matches('{').trim_end();
                if matcher
                    .as_ref()
                    .is_some_and(|m| !m.is_match(sig.as_bytes()).unwrap_or(false))
                {
                    continue;
                }
                let _ = writeln!(out, "{disp}:{}: {sig}", idx + 1);
                emitted += 1;
                if max_lines > 0 && emitted >= max_lines {
                    truncated = true;
                    break 'files;
                }
            }
        }
    }
    if truncated {
        let _ = writeln!(out, "... [truncated at {max_lines} outline lines — pass --max-lines 0 for all]");
    }
    (0, out, String::new())
}

// ============================================================================
// Built-in: `slice` (multi-file ranged line viewer in 1 call)
// ============================================================================

pub struct SliceCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for SliceCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                let (c, out, err) = run_slice_sync(&args, &cwd, &ctx);
                if !out.is_empty() {
                    let _ = stdout.write_all(out.as_bytes());
                }
                if !err.is_empty() {
                    let _ = stderr.write_all(err.as_bytes());
                }
                c
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn parse_slice_spec(spec: &str, default_ctx: usize) -> Option<(&str, usize, usize)> {
    // Handles Windows paths like `C:/foo/bar.rs:10-20` by scanning from the right!
    let colon = spec.rfind(':')?;
    let path_part = &spec[..colon];
    let range_part = &spec[colon + 1..];
    if range_part.is_empty() || path_part.is_empty() {
        return None;
    }
    if let Some((a, b)) = range_part.split_once('-') {
        let s = a.trim().parse::<usize>().ok()?.max(1);
        let e = if b.trim().is_empty() {
            s.saturating_add(50)
        } else {
            b.trim().parse::<usize>().ok()?.max(s)
        };
        Some((path_part, s, e))
    } else {
        let center = range_part.trim().parse::<usize>().ok()?.max(1);
        Some((
            path_part,
            center.saturating_sub(default_ctx).max(1),
            center.saturating_add(default_ctx),
        ))
    }
}

const SLICE_SPECS: &[FlagSpec] = &[
    FlagSpec::usize_range("context", Some('C'), Some("context"), 0, usize::MAX),
    FlagSpec::flag("no_line_number", Some('N'), Some("no-line-number")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_slice_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("slice", SLICE_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            PosixArgParser::format_usage(
                "slice",
                "[OPTIONS] <file:start-end | file:line> [...]",
                "View line ranges from one or more files.",
                SLICE_SPECS,
            ),
            String::new(),
        );
    }
    let context = parsed.last_usize("context").unwrap_or(10);
    let show_nums = !parsed.has("no_line_number");
    let specs = parsed.into_positionals();

    if specs.is_empty() {
        return (
            1,
            String::new(),
            "slice: usage: slice <file:start-end | file:line> [...]\n".to_string(),
        );
    }

    let mut out = String::new();
    let mut err = String::new();
    let mut code = 0;
    for (idx, raw) in specs.iter().enumerate() {
        let Some((file_str, start_l, end_l)) = parse_slice_spec(raw, context) else {
            err.push_str(&format!(
                "slice: invalid spec '{raw}' (expected file:start-end or file:line)\n"
            ));
            code = 1;
            continue;
        };
        let full = match ctx.resolve_path(cwd, file_str, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        match workspace_cache::global().read_file_verified(&full) {
            Ok(bytes) => {
                if idx > 0 {
                    out.push('\n');
                }
                let decoded =
                    crate::encoding::decode_bytes_smart(&bytes, ctx.fallback_preference(), true);
                ctx.record_lossy_replacements(decoded.invalid_sequences);
                let text = decoded.text;
                let lines: Vec<&str> = text.lines().collect();
                if lines.is_empty() || start_l > lines.len() {
                    out.push_str(&format!(
                        "==> {file_str}:{start_l}-{end_l} (of {}, past EOF) <==\n",
                        lines.len()
                    ));
                    continue;
                }
                let s = start_l;
                let e = end_l.min(lines.len());
                out.push_str(&format!("==> {file_str}:{s}-{e} (of {}) <==\n", lines.len()));
                for lnum in s..=e {
                    let line = lines[lnum - 1].trim_end_matches('\r');
                    if show_nums {
                        out.push_str(&format!("{lnum}: {line}\n"));
                    } else {
                        out.push_str(&format!("{line}\n"));
                    }
                }
            }
            Err(e) => {
                err.push_str(&format!("slice: {file_str}: {e}\n"));
                code = 1;
            }
        }
    }
    (code, out, err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn jq_precedence_unary_recursion_and_values() {
        let doc = serde_json::json!({"a": 5, "arr": [1, null, "x"]});

        let no_abort = AtomicBool::new(false);
        let mul_mod = parse_jq_expr("10 * 2 % 6").unwrap();
        assert_eq!(eval_jq(&mul_mod, &doc, &no_abort).unwrap(), vec![serde_json::json!(2)]);

        let sub_add = parse_jq_expr("10 - 3 + 2").unwrap();
        assert_eq!(eval_jq(&sub_add, &doc, &no_abort).unwrap(), vec![serde_json::json!(9)]);

        let neg_field = parse_jq_expr("-.a").unwrap();
        assert_eq!(eval_jq(&neg_field, &doc, &no_abort).unwrap(), vec![serde_json::json!(-5)]);

        let sci = parse_jq_expr("1e-5").unwrap();
        let sci_res = eval_jq(&sci, &doc, &no_abort).unwrap();
        assert!((sci_res[0].as_f64().unwrap() - 1e-5).abs() < 1e-12);

        let vals = parse_jq_expr(".arr[] | values").unwrap();
        assert_eq!(
            eval_jq(&vals, &doc, &no_abort).unwrap(),
            vec![serde_json::json!(1), serde_json::json!("x")]
        );

        let deep = format!("{}.{}", "(".repeat(200), ")".repeat(200));
        assert!(parse_jq_expr(&deep).is_err());

        // UTF-8 BOM + jq filter
        let bom_raw = "\u{FEFF}{\"k\":\"ok\"}";
        let clean_raw = bom_raw.strip_prefix('\u{FEFF}').unwrap_or(bom_raw);
        let parsed_doc: Value = serde_json::from_str(clean_raw).unwrap();
        let k_expr = parse_jq_expr(".k").unwrap();
        assert_eq!(
            eval_jq(&k_expr, &parsed_doc, &no_abort).unwrap(),
            vec![serde_json::json!("ok")]
        );
    }

    #[test]
    fn outline_max_lines_zero_and_slice_past_eof() {
        let base = std::env::temp_dir().join(format!("fastsh_code_tests_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let rs = base.join("m.rs");
        fs::write(
            &rs,
            "pub fn f1() {}\npub fn f2() {}\npub fn f3() {}\npub fn f4() {}\n",
        )
        .unwrap();

        let ctx = ExecCtx {
            stats: Arc::new(crate::shell::ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        let (c, out, err) = run_outline_sync(
            &["--max-lines".into(), "0".into(), "m.rs".into()],
            &base,
            &ctx,
        );
        assert_eq!(c, 0, "err: {err}");
        assert!(out.contains("f1"));
        assert!(out.contains("f4"));
        assert!(!out.contains("truncated at"));

        let (sc, sout, serr) = run_slice_sync(&["m.rs:10-20".into()], &base, &ctx);
        assert_eq!(sc, 0, "err: {serr}");
        assert!(sout.contains("past EOF"));

        // jq i64::MIN % -1 must not panic
        let mod_expr = parse_jq_expr("-9223372036854775808 % -1").unwrap();
        assert_eq!(eval_jq(&mod_expr, &serde_json::Value::Null, &AtomicBool::new(false)).unwrap(), vec![serde_json::json!(0)]);

        // outline includes Rust pub(crate), pub(super), unsafe fn, const fn, but still excludes pub use
        assert!(is_outline_line("rs", "pub(crate) fn helper() {}"));
        assert!(is_outline_line("rs", "pub(super) struct Inner;"));
        assert!(is_outline_line("rs", "unsafe fn danger() {}"));
        assert!(is_outline_line("rs", "const fn cval() -> usize { 1 }"));
        assert!(!is_outline_line("rs", "pub(crate) use foo::bar;"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn outline_match_filters_declarations_before_the_line_limit() {
        let base = std::env::temp_dir().join(format!("fastsh_outline_match_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let file = "path_only.rs";
        let mut source: String = (0..200).map(|i| format!("fn filler_{i}() {{}}\n")).collect();
        source.push_str("pub fn pick_one() {\n    body_only();\n}\npub fn pick_two() {}\n");
        fs::write(base.join(file), source).unwrap();
        let ctx = ExecCtx {
            stats: Arc::new(crate::shell::ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        let run = |args: &[&str]| {
            let args: Vec<_> = args.iter().map(|&s| s.to_owned()).collect();
            run_outline_sync(&args, &base, &ctx)
        };

        let (code, out, err) = run(&[file]);
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("filler_199") && out.contains("truncated at 200"));
        assert!(!out.contains("pick_one"));

        let pattern = r"^pub fn pick_(one|two)\(\)";
        let (code, out, err) = run(&["--match", pattern, "-n", "1", file]);
        assert_eq!(code, 0, "{err}");
        assert_eq!(out.lines().next(), Some("path_only.rs:201: pub fn pick_one()"));
        assert!(out.contains("truncated at 1") && !out.contains("pick_two"));

        let (code, out, err) = run(&["-n", "0", "--match", pattern, file]);
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "path_only.rs:201: pub fn pick_one()\npath_only.rs:204: pub fn pick_two() {}\n"
        );
        assert_eq!(
            run(&["--match", "path_only|body_only", file]),
            (0, String::new(), String::new())
        );

        let (code, out, err) = run(&["--match", "[", "missing.rs"]);
        assert_eq!(code, 1);
        assert!(
            out.is_empty() && err.contains("regex") && !err.contains("missing.rs"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn outline_strips_utf8_bom_on_line_one_and_jq_respects_abort() {
        let base = std::env::temp_dir().join(format!("fastsh_code_bom_abort_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let rs = base.join("bom.rs");
        fs::write(&rs, "\u{FEFF}pub fn bom_first_line() {}\npub fn second_line() {}\n").unwrap();

        let ctx = ExecCtx {
            stats: Arc::new(crate::shell::ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        let (c, out, err) = run_outline_sync(&["bom.rs".into()], &base, &ctx);
        assert_eq!(c, 0, "err: {err}");
        assert!(out.contains("bom.rs:1: pub fn bom_first_line()"), "out: {out}");
        assert!(out.contains("bom.rs:2: pub fn second_line()"), "out: {out}");
        assert!(!out.contains('\u{FEFF}'));

        let expr = parse_jq_expr(".[]").unwrap();
        let doc = serde_json::json!([1, 2, 3]);
        let aborted = AtomicBool::new(true);
        assert!(eval_jq(&expr, &doc, &aborted).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn jq_pratt_64bit_streams_and_flag_edge_cases() {
        let no_abort = AtomicBool::new(false);

        // 1. Exact 64-bit integer equality & arithmetic (9007199254740992 != 9007199254740993)
        let neq = parse_jq_expr("9007199254740992 != 9007199254740993").unwrap();
        assert_eq!(eval_jq(&neq, &Value::Null, &no_abort).unwrap(), vec![serde_json::json!(true)]);

        let eq = parse_jq_expr("9007199254740992 == 9007199254740993").unwrap();
        assert_eq!(eval_jq(&eq, &Value::Null, &no_abort).unwrap(), vec![serde_json::json!(false)]);

        let add64 = parse_jq_expr("9007199254740992 + 1 == 9007199254740993").unwrap();
        assert_eq!(eval_jq(&add64, &Value::Null, &no_abort).unwrap(), vec![serde_json::json!(true)]);

        // 2. [1,2,3] | add -> 6 (exact integer, not 6.0)
        let add_expr = parse_jq_expr("[1,2,3] | add").unwrap();
        let add_res = eval_jq(&add_expr, &Value::Null, &no_abort).unwrap();
        assert_eq!(add_res, vec![serde_json::json!(6)]);
        assert_eq!(serde_json::to_string(&add_res[0]).unwrap(), "6");

        // 3. Array subtraction `. - [2]`
        let arr_sub = parse_jq_expr(". - [2]").unwrap();
        assert_eq!(
            eval_jq(&arr_sub, &serde_json::json!([1, 2, 3, 2]), &no_abort).unwrap(),
            vec![serde_json::json!([1, 3])]
        );

        // 4. Multi-value stream BinOp and ObjCtor
        let stream_binop = parse_jq_expr("(1, 2) + (10, 20)").unwrap();
        assert_eq!(
            eval_jq(&stream_binop, &Value::Null, &no_abort).unwrap(),
            vec![
                serde_json::json!(11),
                serde_json::json!(21),
                serde_json::json!(12),
                serde_json::json!(22),
            ]
        );

        let stream_obj = parse_jq_expr("{a: (1, 2), b: (3, 4)}").unwrap();
        assert_eq!(
            eval_jq(&stream_obj, &Value::Null, &no_abort).unwrap(),
            vec![
                serde_json::json!({"a": 1, "b": 3}),
                serde_json::json!({"a": 1, "b": 4}),
                serde_json::json!({"a": 2, "b": 3}),
                serde_json::json!({"a": 2, "b": 4}),
            ]
        );

        // 5. Fail-closed jq syntax errors (exit 3)
        for bad in ["", "1 +", "((1)", "unknown_func", "\"unterminated", "select()"] {
            assert!(parse_jq_expr(bad).is_err(), "expected error for `{bad}`");
        }
        let bad_cli = crate::shell::run_command("printf '{}' | jq '1 +'", None, None)
            .await
            .unwrap();
        assert_eq!(bad_cli.exit_code, 3);

        // 6. jq -rcs short cluster, slice -C5 / --context=5, outline --max-lines invalid numbers
        let jq_rcs = crate::shell::run_command(
            "printf '{\"x\":\"a\"}\\n{\"x\":\"b\"}\\n' | jq -rcs '.[1].x'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(jq_rcs.exit_code, 0, "stderr: {}", jq_rcs.stderr);
        assert_eq!(jq_rcs.stdout.trim(), "b");

        let base = std::env::temp_dir().join(format!("fastsh_code_t2_flags_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let file = base.join("sample.rs");
        fs::write(&file, "fn f1() {}\nfn f2() {}\nfn f3() {}\nfn f4() {}\nfn f5() {}\n").unwrap();
        let cwd_str = base.to_string_lossy().into_owned();

        let slice_c5 = crate::shell::run_command("slice -C1 sample.rs:3", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(slice_c5.exit_code, 0, "stderr: {}", slice_c5.stderr);
        assert!(slice_c5.stdout.contains("2: fn f2()"));
        assert!(slice_c5.stdout.contains("4: fn f4()"));
        assert!(!slice_c5.stdout.contains("5: fn f5()"));

        let slice_eq = crate::shell::run_command("slice --context=1 sample.rs:3", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(slice_eq.exit_code, 0, "stderr: {}", slice_eq.stderr);
        assert!(slice_eq.stdout.contains("2: fn f2()"));

        for bad_flag_cmd in [
            "slice -C -1 sample.rs:1",
            "slice --context=abc sample.rs:1",
            "outline --max-lines=-1 sample.rs",
            "outline --max-lines abc sample.rs",
        ] {
            let r = crate::shell::run_command(bad_flag_cmd, Some(&cwd_str), None)
                .await
                .unwrap();
            assert_ne!(r.exit_code, 0, "expected error for `{bad_flag_cmd}`");
        }

        crate::workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn outline_uses_workspace_walk_gitignore_hint_and_root_fence() {
        let base = std::env::temp_dir().join(format!("fastsh_outline_walk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let outside = base.join("outside");
        fs::create_dir_all(repo.join("src").join("ignored_sub")).unwrap();
        fs::create_dir_all(repo.join("ignored_dir")).unwrap();
        fs::create_dir_all(repo.join(".hidden_dir")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        fs::write(repo.join(".gitignore"), "ignored_dir/\nignored_sub/\n").unwrap();
        fs::write(repo.join("src").join("lib.rs"), "pub fn visible_api() {}\n").unwrap();
        fs::write(
            repo.join("src").join("ignored_sub").join("skip.rs"),
            "pub fn ignored_sub_api() {}\n",
        )
        .unwrap();
        fs::write(
            repo.join("ignored_dir").join("skip.rs"),
            "pub fn ignored_dir_api() {}\n",
        )
        .unwrap();
        fs::write(
            repo.join(".hidden_dir").join("secret.rs"),
            "pub fn hidden_api() {}\n",
        )
        .unwrap();
        fs::write(outside.join("secret.rs"), "pub fn outside_secret() {}\n").unwrap();

        #[cfg(windows)]
        let _ = std::os::windows::fs::symlink_file(
            outside.join("secret.rs"),
            repo.join("src").join("escape.rs"),
        );

        let repo_str = repo.to_string_lossy().into_owned();
        let cold = crate::shell::run_command_with_root("outline .", Some(&repo_str), None, Some(&repo))
            .await
            .unwrap();
        assert_eq!(cold.exit_code, 0, "stderr: {}", cold.stderr);
        assert!(cold.stdout.contains("visible_api"), "cold: {}", cold.stdout);
        assert!(!cold.stdout.contains("ignored_dir_api"), "cold: {}", cold.stdout);
        assert!(!cold.stdout.contains("ignored_sub_api"), "cold: {}", cold.stdout);
        assert!(!cold.stdout.contains("hidden_api"), "cold: {}", cold.stdout);
        assert!(!cold.stdout.contains("outside_secret"), "cold: {}", cold.stdout);
        assert!(
            cold.hint.as_deref().unwrap_or("").contains("hidden/ignored skipped"),
            "hint: {:?}",
            cold.hint
        );

        let warm = crate::shell::run_command_with_root("outline .", Some(&repo_str), None, Some(&repo))
            .await
            .unwrap();
        assert_eq!(warm.exit_code, 0, "stderr: {}", warm.stderr);
        assert_eq!(warm.stdout, cold.stdout);
        assert!(
            warm.hint.as_deref().unwrap_or("").contains("hidden/ignored skipped"),
            "warm hint: {:?}",
            warm.hint
        );

        // Ancestor `.gitignore` discovery when walking subdirectory `src/`
        let sub_str = repo.join("src").to_string_lossy().into_owned();
        let sub = crate::shell::run_command("outline .", Some(&sub_str), None)
            .await
            .unwrap();
        assert_eq!(sub.exit_code, 0, "stderr: {}", sub.stderr);
        assert!(sub.stdout.contains("visible_api"), "sub: {}", sub.stdout);
        assert!(!sub.stdout.contains("ignored_sub_api"), "sub: {}", sub.stdout);

        crate::workspace_cache::global().unwatch_root(&repo);
        crate::workspace_cache::global().unwatch_root(&repo.join("src"));
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn jq_null_input_alternative_operator_and_code_help_flags() {
        let no_abort = AtomicBool::new(false);

        // 1. jq alternative operator `//` semantics, precedence, and short-circuiting
        let doc = serde_json::json!({
            "hooks": null,
            "flag": false,
            "zero": 0,
            "empty_str": "",
            "nested": {"b": "val"}
        });
        for (expr, expected) in [
            (r#".hooks // "none""#, vec![serde_json::json!("none")]),
            (r#".flag // "none""#, vec![serde_json::json!("none")]),
            (r#".zero // "none""#, vec![serde_json::json!(0)]),
            (r#".empty_str // "none""#, vec![serde_json::json!("")]),
            (r#".hooks // .flag // .nested.b // "fb""#, vec![serde_json::json!("val")]),
            (r#"empty // "fallback""#, vec![serde_json::json!("fallback")]),
            (r#"(null, 1, false, 2) // 9"#, vec![serde_json::json!(1), serde_json::json!(2)]),
            (r#"(null, false) // 9"#, vec![serde_json::json!(9)]),
            (r#"1 // (1 / 0)"#, vec![serde_json::json!(1)]),
            (r#"{h: (.hooks // "none"), z: .zero // 99}"#, vec![serde_json::json!({"h": "none", "z": 0})]),
            (r#"1, null // 2"#, vec![serde_json::json!(1), serde_json::json!(2)]),
        ] {
            let ast = parse_jq_expr(expr).unwrap();
            assert_eq!(eval_jq(&ast, &doc, &no_abort).unwrap(), expected, "expr: {expr}");
        }

        // 2. jq -n / --null-input via CLI without stdin
        let jq_n = crate::shell::run_command(r#"jq -n '{"a": 1, "b": (null // "fb")}'"#, None, None)
            .await
            .unwrap();
        assert_eq!(jq_n.exit_code, 0, "stderr: {}", jq_n.stderr);
        let parsed_val: Value = serde_json::from_str(&jq_n.stdout).unwrap();
        assert_eq!(parsed_val, serde_json::json!({"a": 1, "b": "fb"}));

        let jq_long_n = crate::shell::run_command(r#"jq --null-input -c '{x: (2 + 3)}'"#, None, None)
            .await
            .unwrap();
        assert_eq!(jq_long_n.exit_code, 0, "stderr: {}", jq_long_n.stderr);
        assert_eq!(jq_long_n.stdout.trim(), r#"{"x":5}"#);

        // 3. --help / -h exits 0 cleanly for jq, outline, slice
        for cmd in [
            "jq --help",
            "jq -h",
            "outline --help",
            "outline -h",
            "slice --help",
            "slice -h",
        ] {
            let r = crate::shell::run_command(cmd, None, None).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert!(r.stdout.starts_with("usage: "), "cmd={cmd} out={}", r.stdout);
            assert!(r.stderr.is_empty(), "cmd={cmd} stderr={}", r.stderr);
        }
    }

    #[tokio::test]
    async fn jq_deep_chains_reject_cleanly_and_drop_iteratively() {
        // 1. Moderate valid chain succeeds
        let ok_sum = vec!["1"; 33].join("+");
        let r_ok = crate::shell::run_command(&format!("jq -n '{ok_sum}'"), None, None)
            .await
            .unwrap();
        assert_eq!(r_ok.exit_code, 0, "stderr={}", r_ok.stderr);
        assert_eq!(r_ok.stdout.trim(), "33");

        // 2. Reported 13,000 `+` chain + sibling postfix/elif/cross-precedence chains fail cleanly
        let plus_13k = vec!["1"; 13_001].join("+");
        assert!(parse_jq_expr(&plus_13k).is_err());
        let r_plus = crate::shell::run_command(&format!("jq -n '{plus_13k}'"), None, None)
            .await
            .unwrap();
        assert_eq!(r_plus.exit_code, 3, "stderr={}", r_plus.stderr);
        assert!(r_plus.stderr.contains("maximum depth"), "stderr={}", r_plus.stderr);

        let dot_13k = ".a".repeat(13_000);
        assert!(parse_jq_expr(&dot_13k).is_err());

        let idx_13k = format!(".{}", "[0]".repeat(13_000));
        assert!(parse_jq_expr(&idx_13k).is_err());

        let elif_5k = format!(
            "if false then 1 {}else 2 end",
            "elif false then 1 ".repeat(5_000)
        );
        assert!(parse_jq_expr(&elif_5k).is_err());

        // Cross-precedence stacking (40 `*` + 40 `+` = height > MAX_JQ_DEPTH) must not bypass height limit
        let cross_prec = format!(
            "{}+{}",
            vec!["1"; 41].join("*"),
            vec!["1"; 40].join("+")
        );
        assert!(parse_jq_expr(&cross_prec).is_err());

        // 3. Tight-stack guard (512 KiB in debug -> guarantees wide ARM64 2 MiB headroom)
        std::thread::Builder::new()
            .name("jq_tight_stack".into())
            .stack_size(512 * 1024)
            .spawn(|| {
                let parens = format!("{}.{}", "(".repeat(200), ")".repeat(200));
                assert!(parse_jq_expr(&parens).is_err());
                let bracks = format!("{}.{}", "[".repeat(200), "]".repeat(200));
                assert!(parse_jq_expr(&bracks).is_err());
                let negs = format!("{}1", "-".repeat(200));
                assert!(parse_jq_expr(&negs).is_err());
                let objs = format!("{}1{}", "{a:".repeat(200), "}".repeat(200));
                assert!(parse_jq_expr(&objs).is_err());
                let ifs = format!("{}1{}", "if true then ".repeat(200), " end".repeat(200));
                assert!(parse_jq_expr(&ifs).is_err());
            })
            .unwrap()
            .join()
            .unwrap();

        // 4. Synthetic 50,000-deep JqExpr drops iteratively without overflowing the stack
        let mut deep = JqExpr::Literal(Value::Number(Number::from(1)));
        for _ in 0..50_000 {
            deep = JqExpr::BinOp(
                "+".to_string(),
                Box::new(deep),
                Box::new(JqExpr::Literal(Value::Number(Number::from(1)))),
            );
        }
        drop(deep);
    }

    #[test]
    fn jq_test_regex_cache_2k_items_and_structural_order_group_by_unique() {
        let abort = AtomicBool::new(false);

        // 1. 2,000 items with test("^item_[0-9]+$")
        let items: Vec<Value> = (0..2000)
            .map(|i| {
                if i % 2 == 0 {
                    Value::String(format!("item_{i}"))
                } else {
                    Value::String(format!("other_{i}"))
                }
            })
            .collect();
        let expr = parse_jq_expr(r#"map(select(test("^item_[0-9]+$"))) | length"#).unwrap();
        let out = eval_jq_depth(&expr, &Value::Array(items), 0, &abort).unwrap();
        assert_eq!(out, vec![serde_json::json!(1000)]);

        // 2. Heterogeneous total order: Null < false < true < Number < String < Array < Object
        let mixed = serde_json::json!([{"a": 1}, [1], "a", 10, 2, true, false, null]);
        let sort_expr = parse_jq_expr("sort").unwrap();
        let sorted = eval_jq_depth(&sort_expr, &mixed, 0, &abort).unwrap();
        assert_eq!(
            sorted,
            vec![serde_json::json!([null, false, true, 2, 10, "a", [1], {"a": 1}])]
        );

        // 3. group_by(.n) on [10, 2, 10, 2] must group 2 before 10 (numeric order, not "10" < "2")
        let nums = serde_json::json!([
            {"n": 10, "id": "a"},
            {"n": 2, "id": "b"},
            {"n": 10, "id": "c"},
            {"n": 2, "id": "d"}
        ]);
        let grp_expr = parse_jq_expr("group_by(.n)").unwrap();
        let grouped = eval_jq_depth(&grp_expr, &nums, 0, &abort).unwrap();
        assert_eq!(
            grouped,
            vec![serde_json::json!([
                [{"n": 2, "id": "b"}, {"n": 2, "id": "d"}],
                [{"n": 10, "id": "a"}, {"n": 10, "id": "c"}]
            ])]
        );

        // 4. unique on arrays of objects
        let objs = serde_json::json!([
            {"b": 2, "a": 1},
            {"a": 1, "b": 3},
            {"a": 1, "b": 2},
            {"a": 2}
        ]);
        let uniq_expr = parse_jq_expr("unique").unwrap();
        let uniqued = eval_jq_depth(&uniq_expr, &objs, 0, &abort).unwrap();
        assert_eq!(
            uniqued,
            vec![serde_json::json!([
                {"a": 2},
                {"a": 1, "b": 2},
                {"a": 1, "b": 3}
            ])]
        );
    }
}
