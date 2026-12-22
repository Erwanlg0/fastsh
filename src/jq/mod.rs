//! Built-in `jq`: command line, input reading and output.

mod builtins;
mod dates;
mod eval;
mod parse;
mod value;

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

use deno_task_shell::{
    ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader, ShellPipeWriter,
};
use futures::future::LocalBoxFuture;
use futures::FutureExt;

use crate::args::{FlagSpec, ParseOptions, ParsedValue, PosixArgParser};
use crate::shell::{arg_strings, ExecCtx, PathAccess};
use crate::workspace_cache;

use eval::{Inputs, Interp, Stop};
use value::{Indent, JsonReader, Object, Value};

/// Most output one invocation produces.
const MAX_OUTPUT: usize = 64 * 1024 * 1024;
const DEEP_STACK: usize = 256 * 1024 * 1024;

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
            let env: HashMap<OsString, OsString> = context
                .state
                .env_vars()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_jq_sync_env(
                    &args,
                    &cwd,
                    &ctx,
                    stdin,
                    &mut stdout,
                    &mut stderr,
                    Some(&env),
                )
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
    FlagSpec::flag("raw_output0", None, Some("raw-output0")),
    FlagSpec::flag("join_output", Some('j'), Some("join-output")),
    FlagSpec::flag("raw_input", Some('R'), Some("raw-input")),
    FlagSpec::flag("compact_output", Some('c'), Some("compact-output")),
    FlagSpec::flag("null_input", Some('n'), Some("null-input")),
    FlagSpec::flag("slurp", Some('s'), Some("slurp")),
    FlagSpec::flag("exit_status", Some('e'), Some("exit-status")),
    FlagSpec::flag("monochrome", Some('M'), Some("monochrome-output")),
    FlagSpec::flag("color", Some('C'), Some("color-output")),
    FlagSpec::flag("unbuffered", None, Some("unbuffered")),
    FlagSpec::flag("sort_keys", Some('S'), Some("sort-keys")),
    FlagSpec::flag("tab", None, Some("tab")),
    FlagSpec::str("indent", None, Some("indent")),
    FlagSpec::flag("from_file", Some('f'), Some("from-file")),
    FlagSpec::pair("arg", None, Some("arg")),
    FlagSpec::pair("argjson", None, Some("argjson")),
    FlagSpec::pair("slurpfile", None, Some("slurpfile")),
    FlagSpec::pair("rawfile", None, Some("rawfile")),
    FlagSpec::flag("args", None, Some("args")),
    FlagSpec::flag("jsonargs", None, Some("jsonargs")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

#[derive(Default)]
struct Options {
    raw_out: bool,
    join: bool,
    nul: bool,
    raw_input: bool,
    null_input: bool,
    slurp: bool,
    exit_status: bool,
    sort_keys: bool,
    from_file: bool,
    indent: Option<usize>,
    tab: bool,
    compact: bool,
    /// `--arg` and friends in order: (flag, name, value).
    bindings: Vec<(&'static str, String, String)>,
    filter: Option<String>,
    files: Vec<String>,
    /// `--args` / `--jsonargs` values: (is JSON, text).
    positional: Vec<(bool, String)>,
}

/// Flags were already validated; this pass keeps their order relative to the
/// operands, which `--args` and `--jsonargs` depend on.
fn read_options(args: &[String]) -> Result<Options, String> {
    let parsed = PosixArgParser::parse("jq", JQ_SPECS, args, ParseOptions::default())?;
    let mut o = Options {
        raw_out: parsed.has("raw_output"),
        join: parsed.has("join_output"),
        nul: parsed.has("raw_output0"),
        raw_input: parsed.has("raw_input"),
        null_input: parsed.has("null_input"),
        slurp: parsed.has("slurp"),
        exit_status: parsed.has("exit_status"),
        sort_keys: parsed.has("sort_keys"),
        from_file: parsed.has("from_file"),
        tab: parsed.has("tab"),
        compact: parsed.has("compact_output"),
        ..Options::default()
    };
    if let Some(n) = parsed.last_str("indent") {
        match n.parse::<usize>() {
            Ok(n) if n <= 7 => o.indent = Some(n),
            _ => return Err("jq: --indent takes a number between 0 and 7".into()),
        }
    }
    for (id, val) in parsed.occurrences() {
        if let ParsedValue::Pair(name, v) = val {
            let id = match id {
                "arg" => "arg",
                "argjson" => "argjson",
                "slurpfile" => "slurpfile",
                _ => "rawfile",
            };
            o.bindings.push((id, name.clone(), v.clone()));
        }
    }
    let mut mode = None;
    let mut literal = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !literal && a.len() > 1 && a.starts_with('-') {
            match a.as_str() {
                "--" => literal = true,
                "--args" => mode = Some(false),
                "--jsonargs" => mode = Some(true),
                "--arg" | "--argjson" | "--slurpfile" | "--rawfile" => i += 2,
                "--indent" => i += 1,
                _ => {}
            }
        } else if o.filter.is_none() {
            o.filter = Some(a.clone());
        } else if let Some(json) = mode {
            o.positional.push((json, a.clone()));
        } else {
            o.files.push(a.clone());
        }
        i += 1;
    }
    Ok(o)
}

fn is_valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// Names a filter may use as `$name` on this command line.
fn bound_names(o: &Options) -> Vec<Rc<str>> {
    let mut names: Vec<Rc<str>> = vec!["ARGS".into()];
    names.extend(
        o.bindings
            .iter()
            .filter(|(_, n, _)| is_valid_name(n))
            .map(|(_, n, _)| n.as_str().into()),
    );
    names
}

/// Pre-execution probe for the external fallback: only a filter that is valid jq
/// but outside this built-in qualifies. Runs before any input is read.
pub(crate) fn jq_unsupported_filter_reason(args: &[String]) -> Option<String> {
    let o = read_options(args).ok()?;
    if o.from_file || args.iter().any(|a| a == "-h" || a == "--help") {
        return None;
    }
    let err = parse::compile(o.filter.as_deref().unwrap_or("."), &bound_names(&o)).err()?;
    match *err.0 {
        parse::ErrorKind::Unsupported(what) => Some(format!("unsupported jq filter ({what})")),
        parse::ErrorKind::Syntax(_) => None,
    }
}

/// Whether this command line reads standard input. When in doubt the answer is yes: input that
/// is not needed does no harm, and dropped input gives a wrong result.
pub(crate) fn needs_stdin(args: &[String]) -> bool {
    let Ok(o) = read_options(args) else {
        return true;
    };
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return false;
    }
    let is_stdin = |name: &String| name == "-";
    let filter_file = o.from_file && o.filter.as_ref().is_some_and(is_stdin);
    let bound = |(kind, _, value): &(&str, String, String)| kind.ends_with("file") && value == "-";
    if filter_file || o.files.iter().any(is_stdin) || o.bindings.iter().any(bound) {
        return true;
    }
    if !o.files.is_empty() {
        return false;
    }
    !o.null_input
        || o.from_file
        || parse::compile(o.filter.as_deref().unwrap_or("."), &bound_names(&o))
            .map_or(true, |p| p.reads_input)
}

pub(crate) fn run_jq_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    run_jq_sync_env(args, cwd, ctx, stdin, stdout, stderr, None)
}

struct Failure {
    code: i32,
    message: String,
}

fn fail(code: i32, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}

/// Reads an operand (a file, `-` or the null device) as text.
fn read_text(
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: &ShellPipeReader,
    name: &str,
) -> Result<String, Failure> {
    let bytes = if name == "-" {
        crate::shell::read_stdin(stdin, ctx, 0)
            .map_err(|e| fail(2, format!("jq: {e}")))?
    } else if crate::shell::fence::is_null_device(name) {
        Vec::new()
    } else {
        let full = ctx
            .resolve_path(cwd, name, PathAccess::Read)
            .map_err(|m| fail(1, m))?;
        match workspace_cache::global().read_file_verified(&full) {
            Ok(b) => (*b).clone(),
            Err(e) => return Err(fail(2, format!("jq: {name}: {e}"))),
        }
    };
    let decoded = crate::encoding::decode_vec_smart(bytes, ctx.fallback_preference(), true);
    ctx.record_lossy_replacements(decoded.invalid_sequences);
    let mut text = decoded.text;
    if text.starts_with('\u{feff}') {
        text.drain(..'\u{feff}'.len_utf8());
    }
    Ok(text)
}

/// Everything the evaluation needs, so it can move to a deeper stack.
struct Job {
    filter: String,
    names: Vec<Rc<str>>,
    vars: Vec<(String, VarSource)>,
    positional: Vec<(bool, String)>,
    documents: Vec<(String, String)>,
    env: Vec<(String, String)>,
    raw_input: bool,
    null_input: bool,
    slurp: bool,
    raw_out: bool,
    join: bool,
    nul: bool,
    sort_keys: bool,
    exit_status: bool,
    indent: Indent,
}

enum VarSource {
    Text(String),
    Json(String),
    Slurp(String),
}

#[derive(Default)]
struct Done {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Lazily reads documents, so output before a malformed one is still produced.
#[derive(Default)]
struct Documents {
    documents: Vec<(String, String)>,
    at: usize,
    pos: usize,
    line: usize,
    name: String,
    raw_input: bool,
    slurp: bool,
    slurped: bool,
    failed: bool,
    parse_error: Option<String>,
}

impl Documents {
    fn read(&mut self) -> Option<Result<Value, String>> {
        if self.failed {
            return None;
        }
        if self.slurp {
            if self.slurped {
                return None;
            }
            self.slurped = true;
            if self.raw_input {
                let all: String = self.documents.iter().map(|(_, t)| t.as_str()).collect();
                return Some(Ok(Value::str(all)));
            }
            let mut all = Vec::new();
            self.slurp = false;
            while let Some(v) = self.read() {
                match v {
                    Ok(v) => all.push(v),
                    Err(e) => return Some(Err(e)),
                }
            }
            self.slurp = true;
            return Some(Ok(Value::arr(all)));
        }
        while self.at < self.documents.len() {
            let (name, text) = &self.documents[self.at];
            if self.raw_input {
                if self.pos < text.len() {
                    let rest = &text[self.pos..];
                    let end = rest.find('\n');
                    let line = &rest[..end.unwrap_or(rest.len())];
                    let v = Value::str(line.trim_end_matches('\r'));
                    self.pos += end.map_or(rest.len(), |e| e + 1);
                    self.line += 1;
                    self.name.clone_from(name);
                    return Some(Ok(v));
                }
            } else {
                let mut r = JsonReader::new(text);
                r.pos = self.pos;
                match r.next_value() {
                    Ok(Some(v)) => {
                        self.line += text[self.pos..r.pos].matches('\n').count();
                        self.pos = r.pos;
                        self.name.clone_from(name);
                        return Some(Ok(v));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        self.failed = true;
                        self.parse_error = Some(e.clone());
                        return Some(Err(e));
                    }
                }
            }
            self.at += 1;
            self.pos = 0;
            self.line = 0;
        }
        None
    }

    fn location(&self) -> String {
        if self.name.is_empty() {
            return "<unknown>".into();
        }
        let text = self.documents.get(self.at).map_or("", |d| d.1.as_str());
        // jq counts the line terminator that follows the value it just read.
        let extra = usize::from(!self.raw_input && text[self.pos..].starts_with(['\r', '\n']));
        format!("{}:{}", self.name, self.line + extra)
    }
}

impl Inputs for Documents {
    fn next_input(&mut self) -> Option<Result<Value, String>> {
        self.read()
    }
}

/// Lets the main loop and `input` share one reader.
struct Shared<'a>(&'a std::cell::RefCell<Documents>);

impl Inputs for Shared<'_> {
    fn next_input(&mut self) -> Option<Result<Value, String>> {
        self.0.borrow_mut().read()
    }
}

fn evaluate(job: Job, abort: &AtomicBool, deep: bool) -> Done {
    let mut done = Done::default();
    let program = match parse::compile(&job.filter, &job.names) {
        Ok(p) => p,
        Err(e) => {
            done.code = 3;
            done.stderr = format!("{e}\n");
            return done;
        }
    };

    // jq 1.7: the first binding of a name wins; names that are not identifiers
    // are only reachable through `$ARGS.named`.
    let mut named = Object::default();
    let mut env = None;
    for (name, source) in &job.vars {
        let value = match source {
            VarSource::Text(t) => Ok(Value::str(t.as_str())),
            VarSource::Json(t) => value::parse_one(t).map_err(|e| {
                format!("jq: invalid JSON text passed to --argjson for '{name}': {e}")
            }),
            VarSource::Slurp(t) => {
                let mut r = JsonReader::new(t);
                let mut all = Vec::new();
                loop {
                    match r.next_value() {
                        Ok(Some(v)) => all.push(v),
                        Ok(None) => break Ok(Value::arr(all)),
                        Err(e) => break Err(format!("jq: bad JSON in --slurpfile '{name}': {e}")),
                    }
                }
            }
        };
        let value = match value {
            Ok(v) => v,
            Err(e) => {
                done.code = 2;
                done.stderr = format!("{e}\n");
                return done;
            }
        };
        if named.get(name).is_some() {
            continue;
        }
        if is_valid_name(name) && name != "ARGS" {
            env = eval::bind_var(&env, name.as_str().into(), value.clone());
        }
        named.insert(name.as_str().into(), value);
    }
    let mut positional = Vec::new();
    for (json, text) in &job.positional {
        if *json {
            match value::parse_one(text) {
                Ok(v) => positional.push(v),
                Err(e) => {
                    done.code = 2;
                    done.stderr = format!("jq: invalid JSON text passed to --jsonargs: {e}\n");
                    return done;
                }
            }
        } else {
            positional.push(Value::str(text.as_str()));
        }
    }
    let mut args = Object::default();
    args.insert("positional".into(), Value::arr(positional));
    args.insert("named".into(), Value::obj(named));
    env = eval::bind_var(&env, "ARGS".into(), Value::obj(args));

    let mut env_vars = Object::default();
    for (k, v) in &job.env {
        env_vars.insert(k.as_str().into(), Value::str(v.as_str()));
    }

    let documents = std::cell::RefCell::new(Documents {
        documents: job.documents,
        raw_input: job.raw_input,
        slurp: job.slurp,
        ..Documents::default()
    });
    let mut shared = Shared(&documents);
    let interp = Interp::new(abort, &mut shared, Value::obj(env_vars), deep);

    let out = &mut done.stdout;
    let mut code = 0;
    // For `-e`: was there an output, and was the last one truthy.
    let mut last: Option<bool> = None;
    let mut first = true;
    loop {
        let input = if job.null_input {
            if !std::mem::take(&mut first) {
                break;
            }
            Value::Null
        } else {
            let next = documents.borrow_mut().read();
            match next {
                Some(Ok(v)) => v,
                Some(Err(_)) => break,
                None => break,
            }
        };
        let result = interp.eval(&program.node, input, &env, &mut |mut v| {
            if job.sort_keys {
                v.sort_keys(0);
            }
            last = Some(v.truthy());
            match &v {
                // A NUL inside the string would read as two outputs; jq refuses it too.
                Value::Str(s) if job.nul && s.contains('\0') => {
                    return Err(Stop::Error(Value::str(
                        "Cannot dump a string containing NUL with --raw-output0 option",
                    )))
                }
                Value::Str(s) if job.raw_out || job.join || job.nul => out.push_str(s),
                _ => {
                    value::write_value(&v, out, job.indent, 0).map_err(|e| Stop::Fatal(e.into()))?
                }
            }
            if job.nul {
                out.push('\0');
            } else if !job.join {
                out.push('\n');
            }
            if out.len() > MAX_OUTPUT {
                return Err(Stop::Fatal("output limit exceeded".into()));
            }
            Ok(())
        });
        done.stderr.push_str(&interp.stderr.take());
        match result {
            // jq treats an uncaught `null` error as the end of the outputs.
            Ok(()) | Err(Stop::Error(Value::Null)) => code = 0,
            Err(Stop::Error(v)) => {
                let at = documents.borrow().location();
                let message = match &v {
                    Value::Str(s) => s.to_string(),
                    other => format!("(not a string): {}", other.to_json()),
                };
                done.stderr
                    .push_str(&format!("jq: error (at {at}): {message}\n"));
                code = 5;
            }
            Err(Stop::Halt(c, text)) => {
                done.stderr.push_str(&text);
                done.code = c;
                return done;
            }
            Err(Stop::Abort) => {
                done.code = 124;
                return done;
            }
            Err(Stop::Break(_)) => code = 0,
            Err(Stop::Fatal(m)) => {
                done.stderr.push_str(&format!("jq: error: {m}\n"));
                done.code = 5;
                return done;
            }
            Err(Stop::Unsupported(m)) => {
                done.stderr
                    .push_str(&format!("jq: unsupported in built-in jq: {m}\n"));
                done.code = 3;
                return done;
            }
        }
    }
    if let Some(e) = documents.borrow().parse_error.as_ref() {
        done.stderr.push_str(&format!("jq: parse error: {e}\n"));
        code = 5;
    }
    if code == 0 && job.exit_status {
        code = match last {
            None => 4,
            Some(false) => 1,
            Some(true) => 0,
        };
    }
    done.code = code;
    done
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_jq_sync_env(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
    env: Option<&HashMap<OsString, OsString>>,
) -> i32 {
    match prepare_and_run(args, cwd, ctx, stdin, env) {
        Ok(done) => {
            if !done.stdout.is_empty() {
                let _ = stdout.write_all(done.stdout.as_bytes());
            }
            if !done.stderr.is_empty() {
                let _ = stderr.write_all(done.stderr.as_bytes());
            }
            done.code
        }
        Err(f) => {
            if !f.message.is_empty() {
                let _ = stderr.write_line(&f.message);
            }
            f.code
        }
    }
}

fn prepare_and_run(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    env: Option<&HashMap<OsString, OsString>>,
) -> Result<Done, Failure> {
    let parsed = PosixArgParser::parse("jq", JQ_SPECS, args, ParseOptions::default())
        .map_err(|e| fail(2, e))?;
    if parsed.has("help") {
        return Ok(Done {
            code: 0,
            stdout: PosixArgParser::format_usage(
                "jq",
                "[OPTIONS] [FILTER] [FILE...]",
                "Filter and transform JSON inputs. -C is accepted, but output is never coloured.",
                JQ_SPECS,
            ),
            stderr: String::new(),
        });
    }
    let o = read_options(args).map_err(|e| fail(2, e))?;
    let filter = match (&o.filter, o.from_file) {
        (Some(f), true) => read_text(cwd, ctx, &stdin, f)?,
        (Some(f), false) => f.clone(),
        (None, true) => return Err(fail(2, "jq: -f requires a filter file")),
        (None, false) => ".".to_string(),
    };
    let names = bound_names(&o);
    // Compile errors are reported before any input is read.
    let (deep, reads_input) = {
        let p = parse::compile(&filter, &names).map_err(|e| fail(3, e.to_string()))?;
        (p.deep, p.reads_input)
    };

    let mut vars = Vec::new();
    for (kind, name, value) in &o.bindings {
        let source = match *kind {
            "arg" => VarSource::Text(value.clone()),
            "argjson" => VarSource::Json(value.clone()),
            "slurpfile" => VarSource::Slurp(read_text(cwd, ctx, &stdin, value)?),
            _ => VarSource::Text(read_text(cwd, ctx, &stdin, value)?),
        };
        vars.push((name.clone(), source));
    }

    let mut documents = Vec::new();
    if !o.null_input || reads_input {
        let targets = if o.files.is_empty() {
            vec!["-".to_string()]
        } else {
            o.files.clone()
        };
        for t in targets {
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return Err(fail(124, ""));
            }
            let label = if t == "-" { "<stdin>" } else { t.as_str() };
            documents.push((label.to_string(), read_text(cwd, ctx, &stdin, &t)?));
        }
    }

    let env: Vec<(String, String)> = match env {
        Some(map) => {
            let mut v: Vec<(String, String)> = map
                .iter()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
                .collect();
            v.sort();
            v
        }
        None => std::env::vars_os()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect(),
    };

    let indent = if o.compact {
        Indent::None
    } else if o.tab {
        Indent::Tab
    } else {
        match o.indent {
            Some(0) => Indent::None,
            Some(n) => Indent::Spaces(n),
            None => Indent::Spaces(2),
        }
    };
    let job = Job {
        filter,
        names,
        vars,
        positional: o.positional,
        documents,
        env,
        raw_input: o.raw_input,
        null_input: o.null_input,
        slurp: o.slurp,
        raw_out: o.raw_out,
        join: o.join,
        nul: o.nul,
        sort_keys: o.sort_keys,
        exit_status: o.exit_status,
        indent,
    };

    let abort = ctx.stats.abort_flag.clone();
    if !deep {
        return Ok(evaluate(job, &abort, false));
    }
    // `Job` holds `Rc<str>` names, so hand the thread plain strings.
    let names: Vec<String> = job.names.iter().map(|n| n.to_string()).collect();
    let Job {
        filter,
        vars,
        positional,
        documents,
        env,
        raw_input,
        null_input,
        slurp,
        raw_out,
        join,
        nul,
        sort_keys,
        exit_status,
        indent,
        ..
    } = job;
    let worker = std::thread::Builder::new()
        .name("jq".into())
        .stack_size(DEEP_STACK)
        .spawn(move || {
            let job = Job {
                filter,
                names: names.into_iter().map(Into::into).collect(),
                vars,
                positional,
                documents,
                env,
                raw_input,
                null_input,
                slurp,
                raw_out,
                join,
                nul,
                sort_keys,
                exit_status,
                indent,
            };
            evaluate(job, &abort, true)
        })
        .map_err(|e| fail(2, format!("jq: {e}")))?;
    worker
        .join()
        .map_err(|_| fail(5, "jq: internal error while evaluating the filter"))
}

/// Entry points for the behavioural tests in `builtins_code`.
#[cfg(test)]
pub(crate) mod testing {
    pub(crate) use super::parse::{ErrorKind, ParseError};
    use super::*;

    pub(crate) fn check(filter: &str, vars: &[&str]) -> Result<(), ParseError> {
        let names: Vec<Rc<str>> = vars.iter().map(|v| (*v).into()).collect();
        parse::compile(filter, &names).map(|_| ())
    }

    pub(crate) fn eval(
        filter: &str,
        input: &serde_json::Value,
        vars: &[(&str, serde_json::Value)],
        abort: &AtomicBool,
    ) -> Result<Vec<serde_json::Value>, String> {
        let names: Vec<Rc<str>> = vars.iter().map(|(n, _)| (*n).into()).collect();
        let program = parse::compile(filter, &names).map_err(|e| e.to_string())?;
        let mut env = None;
        for (name, v) in vars {
            env = eval::bind_var(&env, (*name).into(), value::parse_one(&v.to_string())?);
        }
        let mut none = Documents::default();
        let interp = Interp::new(abort, &mut none, Value::Null, false);
        let mut outputs = Vec::new();
        interp
            .eval(
                &program.node,
                value::parse_one(&input.to_string())?,
                &env,
                &mut |v| {
                    outputs.push(
                        serde_json::from_str(&v.to_json())
                            .map_err(|e| Stop::Fatal(e.to_string()))?,
                    );
                    Ok(())
                },
            )
            .map_err(|e| match e {
                Stop::Error(v) => v
                    .try_to_text()
                    .map_or_else(str::to_string, |t| t.to_string()),
                other => format!("{other:?}"),
            })?;
        Ok(outputs)
    }
}
