use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use deno_task_shell::{
    EnvChange, ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader, ShellPipeWriter,
};
use futures::future::LocalBoxFuture;
use futures::FutureExt;

use crate::args::{FlagSpec, ParseOptions, ParsedValue, PosixArgParser};
use crate::builtins_text::stat_details;
use crate::workspace_cache;

use super::fence::{
    blocked_root_err, canonicalize_clean, check_path_within_clean_root, check_path_within_root,
    is_null_device, is_reparse_or_symlink, normalize_lexical_components, path_starts_with_ci,
    paths_equal_ci, raw_implies_dir_target, raw_trailing_dot_or_space_component, resolve_arg_path,
    resolve_safe_write_target, validate_safe_write_path_components, DirTargetPolicy, ExecCtx,
    NullDevicePolicy, PathAccess, ResolvedWriteTarget,
};
use super::{read_stdin, ExecStats, LINE_RECORD};

pub(super) struct PipeReadAdapter(pub(super) ShellPipeReader);

impl io::Read for PipeReadAdapter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

pub(crate) fn stdin_is_connected(stdin: &ShellPipeReader) -> bool {
    match stdin {
        ShellPipeReader::OsPipe(_) => true,
        ShellPipeReader::StdFile(file) => file
            .metadata()
            .map(|m| m.file_type().is_file())
            .unwrap_or(false),
    }
}

pub(crate) fn arg_strings(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

fn strip_verbatim_for_display(s: &str) -> std::borrow::Cow<'_, str> {
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        std::borrow::Cow::Owned(format!(r"\\{unc}"))
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        std::borrow::Cow::Borrowed(stripped)
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

fn try_strip_prefix_display_ci(base: &Path, path: &Path) -> Option<String> {
    if let Ok(rel) = path.strip_prefix(base) {
        let s = rel.to_string_lossy().replace('\\', "/");
        return Some(if s.is_empty() { ".".to_string() } else { s });
    }
    let b_raw = base.to_string_lossy();
    let p_raw = path.to_string_lossy();
    let b_s = strip_verbatim_for_display(&b_raw).replace('/', "\\");
    let b_trim = b_s.trim_end_matches('\\');
    let p_s = strip_verbatim_for_display(&p_raw).replace('/', "\\");
    let b_low = b_trim.to_ascii_lowercase();
    let p_low = p_s.to_ascii_lowercase();
    if p_low == b_low {
        return Some(".".to_string());
    }
    if p_low.len() > b_low.len()
        && p_low.starts_with(&b_low)
        && p_low.as_bytes()[b_low.len()] == b'\\'
        && p_s.is_char_boundary(b_trim.len() + 1)
    {
        let s = p_s[b_trim.len() + 1..].replace('\\', "/");
        return Some(if s.is_empty() { ".".to_string() } else { s });
    }
    // Unicode case-insensitive / namespace-normalized component prefix strip
    if path_starts_with_ci(path, base) {
        let base_len = base.components().count();
        let mut rel = String::new();
        for comp in path.components().skip(base_len) {
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str(&comp.as_os_str().to_string_lossy());
        }
        return Some(if rel.is_empty() { ".".to_string() } else { rel });
    }
    None
}

/// Root-hoisted display formatter resolved ONCE per directory walk so every walked
/// entry formats with 0 filesystem syscalls and 0 component loops.
#[derive(Clone, Debug)]
pub(crate) enum DisplayPrefix {
    /// Walk root is `cwd` itself: emit `rel_path` directly (zero alloc when borrowed).
    SameAsCwd,
    /// Walk root is strictly under `cwd` (e.g. `src/sub`): emit `<prefix>/<rel_path>`.
    UnderCwd(String),
    /// Walk root is outside `cwd` (e.g. `C:/Users/.../registry`): emit `<prefix>/<rel_path>`.
    External(String),
}

impl DisplayPrefix {
    pub(crate) fn resolve(cwd: &Path, walk_root: &Path) -> Self {
        let root_disp = format_path_display(cwd, walk_root);
        if root_disp == "." {
            return Self::SameAsCwd;
        }
        // If `format_path_display` produced a relative path (no drive prefix / leading slash),
        // `walk_root` is strictly inside `cwd`.
        let is_abs_disp = root_disp.starts_with('/')
            || root_disp.starts_with("//")
            || (root_disp.len() >= 2
                && root_disp.as_bytes()[0].is_ascii_alphabetic()
                && root_disp.as_bytes()[1] == b':');
        let trimmed = root_disp.trim_end_matches('/').to_string();
        if is_abs_disp {
            Self::External(trimmed)
        } else {
            Self::UnderCwd(trimmed)
        }
    }

    #[inline]
    pub(crate) fn format_rel<'a>(&self, rel_from_root: &'a str) -> std::borrow::Cow<'a, str> {
        let clean_rel = rel_from_root.trim_start_matches('/');
        match self {
            Self::SameAsCwd => {
                if clean_rel.is_empty() || clean_rel == "." {
                    std::borrow::Cow::Borrowed(".")
                } else {
                    std::borrow::Cow::Borrowed(clean_rel)
                }
            }
            Self::UnderCwd(prefix) | Self::External(prefix) => {
                if clean_rel.is_empty() || clean_rel == "." {
                    if prefix.len() == 2 && prefix.as_bytes()[1] == b':' {
                        std::borrow::Cow::Owned(format!("{prefix}/"))
                    } else {
                        std::borrow::Cow::Owned(prefix.clone())
                    }
                } else {
                    let mut out = String::with_capacity(prefix.len() + 1 + clean_rel.len());
                    out.push_str(prefix);
                    out.push('/');
                    out.push_str(clean_rel);
                    std::borrow::Cow::Owned(out)
                }
            }
        }
    }

    #[inline]
    pub(crate) fn format_walk_entry<'a>(
        &self,
        walk_root: &Path,
        entry_path: &Path,
        cached_rel: Option<&'a str>,
    ) -> std::borrow::Cow<'a, str> {
        if let Some(rel) = cached_rel {
            return self.format_rel(rel);
        }
        if let Ok(rel) = entry_path.strip_prefix(walk_root) {
            let rel_s = rel.to_string_lossy();
            if rel_s.is_empty() {
                return self.format_rel("");
            }
            if memchr::memchr(b'\\', rel_s.as_bytes()).is_none() {
                return std::borrow::Cow::Owned(self.format_rel(&rel_s).into_owned());
            }
            let norm = rel_s.replace('\\', "/");
            return std::borrow::Cow::Owned(self.format_rel(&norm).into_owned());
        }
        let rel = format_path_display(walk_root, entry_path);
        std::borrow::Cow::Owned(self.format_rel(&rel).into_owned())
    }
}

pub(crate) fn format_path_display(base: &Path, path: &Path) -> String {
    if let Some(rel) = try_strip_prefix_display_ci(base, path) {
        return rel;
    }
    // Skip expensive per-entry `canonicalize_clean` syscalls when `path` cannot be
    // under `base` (no 8.3 short-name `~` mismatch and no symlink/reparse ambiguity
    // when components already diverge case-insensitively across Unicode & `\\?\`).
    let may_have_short_name =
        base.to_string_lossy().contains('~') || path.to_string_lossy().contains('~');
    if !may_have_short_name && !path_starts_with_ci(path, base) {
        let p_raw = path.to_string_lossy();
        let s = strip_verbatim_for_display(&p_raw).replace('\\', "/");
        return if s.is_empty() { ".".to_string() } else { s };
    }
    if let (Ok(cb), Ok(cp)) = (canonicalize_clean(base), canonicalize_clean(path)) {
        if let Some(rel) = try_strip_prefix_display_ci(&cb, &cp) {
            return rel;
        }
    }
    let p_raw = path.to_string_lossy();
    let s = strip_verbatim_for_display(&p_raw).replace('\\', "/");
    if s.is_empty() { ".".to_string() } else { s }
}

pub(crate) fn read_text_inputs(
    files: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: &ShellPipeReader,
    cmd_name: &str,
    stderr: &mut ShellPipeWriter,
) -> Result<Vec<String>, i32> {
    let targets = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files.to_vec()
    };
    let mut lines = Vec::new();
    for f in targets {
        let data: Arc<Vec<u8>> = if f == "-" {
            match read_stdin(stdin, ctx, LINE_RECORD) {
                Ok(buf) => Arc::new(buf),
                Err(e) => {
                    let _ = stderr.write_line(&format!("{cmd_name}: {f}: {e}"));
                    return Err(2);
                }
            }
        } else if is_null_device(&f) {
            // `/dev/null` / `NUL` is a virtual empty file: never joined onto
            // `cwd`, fenced by `--root`, or `symlink_metadata`-probed.
            Arc::new(Vec::new())
        } else {
            let full = match ctx.resolve_path(cwd, &f, PathAccess::Read) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    return Err(1);
                }
            };
            match workspace_cache::global().read_file_verified(&full) {
                Ok(b) => b,
                Err(e) => {
                    let _ = stderr.write_line(&format!("{cmd_name}: {f}: {e}"));
                    return Err(2);
                }
            }
        };
        let decoded = crate::encoding::decode_bytes_smart(&data, ctx.fallback_preference(), true);
        ctx.record_lossy_replacements(decoded.invalid_sequences);
        for line in decoded.text.lines() {
            lines.push(line.to_string());
        }
    }
    Ok(lines)
}

// ============================================================================
// Built-in: `ls`
// ============================================================================

pub(super) const LS_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("all", Some('a'), Some("all")),
    FlagSpec::flag("almost_all", Some('A'), Some("almost-all")),
    FlagSpec::flag("long", Some('l'), None),
    FlagSpec::flag("one", Some('1'), None),
    FlagSpec::flag("human", Some('h'), Some("human-readable")),
    FlagSpec::flag("recursive", Some('R'), Some("recursive")),
    FlagSpec::flag("reverse", Some('r'), Some("reverse")),
    FlagSpec::flag("sort_size", Some('S'), None),
    FlagSpec::flag("sort_time", Some('t'), None),
    FlagSpec::flag("dir_only", Some('d'), Some("directory")),
    FlagSpec::flag("classify", Some('F'), Some("classify")),
    FlagSpec::flag("slash", Some('p'), None),
    FlagSpec::str("indicator_style", None, Some("indicator-style")),
];

/// Leaves out the `/` after folders, for a caller that reads the names as data.
pub(super) const PLAIN_NAMES: &str = "--indicator-style=none";

pub(super) struct LsCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for LsCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;

            let code = tokio::task::spawn_blocking(move || match run_ls_sync(&args, &cwd, &ctx) {
                Ok((code, out, err)) => {
                    if !out.is_empty() {
                        let _ = stdout.write_all(out.as_bytes());
                    }
                    if !err.is_empty() {
                        let _ = stderr.write_all(err.as_bytes());
                    }
                    code
                }
                Err(e) => {
                    let _ = stderr.write_line(&format!("ls: {e}"));
                    if e.starts_with("[blocked by --root") { 1 } else { 2 }
                }
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

#[derive(Default, Clone, Copy)]
struct LsOpts {
    all: bool,
    almost_all: bool,
    long: bool,
    human: bool,
    recursive: bool,
    reverse: bool,
    sort_size: bool,
    sort_time: bool,
    dir_only: bool,
    classify: bool,
    slash: bool,
}

pub(super) fn run_ls_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), String> {
    let parsed = PosixArgParser::parse("ls", LS_FLAGS, args, ParseOptions::default())
        .map_err(|e| e.strip_prefix("ls: ").unwrap_or(&e).to_string())?;
    // Honor POSIX last-flag-wins between `-l` and `-1` when both appear on the command line.
    let mut long = parsed.has("long");
    let has_one = parsed.has("one");
    if long && has_one {
        let mut last_is_long = long;
        for arg in args {
            if arg == "--" {
                break;
            }
            if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
                for ch in arg[1..].chars() {
                    if ch == 'l' {
                        last_is_long = true;
                    } else if ch == '1' {
                        last_is_long = false;
                    }
                }
            }
        }
        long = last_is_long;
    }
    let style = match parsed.last_of(&["classify", "slash", "indicator_style"]) {
        Some("indicator_style") => parsed.last_str("indicator_style"),
        style => style,
    };
    let known = ["classify", "slash", "file-type", "none"];
    if let Some(style) = parsed.strs("indicator_style").iter().find(|style| !known.contains(style)) {
        return Err(format!("invalid argument '{style}' for '--indicator-style'"));
    }
    let opts = LsOpts {
        all: parsed.has("all"),
        almost_all: parsed.has("almost_all"),
        long,
        human: parsed.has("human"),
        recursive: parsed.has("recursive"),
        reverse: parsed.has("reverse"),
        sort_size: parsed.has("sort_size"),
        sort_time: parsed.has("sort_time"),
        dir_only: parsed.has("dir_only"),
        classify: style == Some("classify"),
        slash: matches!(style, Some("slash" | "file-type")) || style.is_none() && !parsed.has("dir_only"),
    };
    let mut targets = parsed.into_positionals();
    if targets.is_empty() {
        targets.push(".".to_string());
    }

    let mut out = String::new();
    let mut err = String::new();
    let mut exit_code = 0;

    let mut files = Vec::new();
    let mut dirs = Vec::new();

    for t in &targets {
        let resolved = match ctx.resolve_path(cwd, t, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                exit_code = 2;
                continue;
            }
        };
        match fs::metadata(&resolved) {
            Ok(meta) => {
                if opts.dir_only || !meta.is_dir() {
                    // Explicit operands use following metadata, so symlink
                    // detection still needs its own lookup (few operands).
                    let is_sym = (opts.long || opts.classify)
                        && fs::symlink_metadata(&resolved)
                            .map(|sm| is_reparse_or_symlink(&sm))
                            .unwrap_or(false);
                    files.push((t.clone(), resolved, meta, is_sym));
                } else {
                    dirs.push((t.clone(), resolved));
                }
            }
            Err(e) => {
                err.push_str(&format!("ls: cannot access '{t}': {e}\n"));
                exit_code = 2;
            }
        }
    }

    let fmt = LsFmt::new();
    if !files.is_empty() {
        sort_ls_entries(&mut files, opts);
        for (name, _path, meta, is_sym) in &files {
            format_ls_entry(&mut out, name, meta, *is_sym, opts, &fmt);
        }
    }

    let show_headers = targets.len() > 1 || opts.recursive;
    let mut visited: HashSet<PathBuf> = HashSet::new();
    for (idx, (display, dir_path)) in dirs.iter().enumerate() {
        if !files.is_empty() || idx > 0 {
            out.push('\n');
        }
        list_dir_recursive(
            &mut out,
            &mut err,
            &mut exit_code,
            display,
            dir_path,
            opts,
            show_headers,
            &mut visited,
            ctx,
            &fmt,
        );
    }

    Ok((exit_code, out, err))
}

/// Per-invocation `ls -l` constants, computed once instead of per entry.
struct LsFmt {
    owner: String,
    now_secs: i64,
}

impl LsFmt {
    fn new() -> Self {
        // Whitespace in a Windows account name (e.g. `Jane Doe`) would shift
        // `awk '{print $5}'` off the size column, so fold it to `_`.
        let owner = std::env::var("USERNAME")
            .ok()
            .map(|u| u.trim().replace(char::is_whitespace, "_"))
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "user".to_string());
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self { owner, now_secs }
    }
}

type LsEntry = (String, PathBuf, fs::Metadata, bool);

#[allow(clippy::too_many_arguments)]
fn list_dir_recursive(
    out: &mut String,
    err: &mut String,
    exit_code: &mut i32,
    display: &str,
    dir_path: &Path,
    opts: LsOpts,
    show_header: bool,
    visited: &mut HashSet<PathBuf>,
    ctx: &ExecCtx,
    fmt: &LsFmt,
) {
    if opts.recursive {
        if let Ok(canon) = canonicalize_clean(dir_path) {
            let ci = PathBuf::from(canon.to_string_lossy().to_ascii_lowercase());
            if !visited.insert(ci) {
                return;
            }
        }
    }
    if show_header {
        out.push_str(&format!("{display}:\n"));
    }
    let read_dir = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(e) => {
            err.push_str(&format!("ls: cannot open '{display}': {e}\n"));
            *exit_code = (*exit_code).max(1);
            return;
        }
    };

    let mut entries: Vec<LsEntry> = Vec::new();
    if opts.all && !opts.almost_all {
        let dot_is_sym = |p: &Path| {
            fs::symlink_metadata(p)
                .map(|sm| is_reparse_or_symlink(&sm))
                .unwrap_or(false)
        };
        if let Ok(m) = fs::metadata(dir_path) {
            let is_sym = dot_is_sym(dir_path);
            entries.push((".".to_string(), dir_path.to_path_buf(), m, is_sym));
        }
        if let Some(parent) = dir_path.parent() {
            if let Ok(m) = fs::metadata(parent) {
                let is_sym = dot_is_sym(parent);
                entries.push(("..".to_string(), parent.to_path_buf(), m, is_sym));
            }
        }
    }

    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !opts.all && !opts.almost_all && name.starts_with('.') {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            // `DirEntry::metadata` does not traverse symlinks, so symlink and
            // reparse detection reuse the already-fetched metadata.
            let is_sym = is_reparse_or_symlink(&meta);
            entries.push((name, entry.path(), meta, is_sym));
        }
    }

    sort_ls_entries(&mut entries, opts);
    let mut subdirs = Vec::new();
    for (name, path, meta, is_sym) in &entries {
        format_ls_entry(out, name, meta, *is_sym, opts, fmt);
        if opts.recursive && meta.is_dir() && name != "." && name != ".." {
            // Never descend through junctions/symlinks (cycles, root escape),
            // and keep every recursed directory inside `--root`.
            if *is_sym {
                continue;
            }
            if let Some(root_dir) = ctx.root.as_deref() {
                if check_path_within_clean_root(root_dir, path, PathAccess::Read).is_err() {
                    continue;
                }
            }
            let sub_disp = if display == "." {
                name.clone()
            } else {
                format!("{}/{}", display.trim_end_matches('/'), name)
            };
            subdirs.push((sub_disp, path.clone()));
        }
    }

    for (sub_disp, sub_path) in subdirs {
        out.push('\n');
        list_dir_recursive(
            out, err, exit_code, &sub_disp, &sub_path, opts, true, visited, ctx, fmt,
        );
    }
}

/// ASCII case-insensitive byte compare with no allocation. Byte-identical to
/// comparing `to_ascii_lowercase()` copies because ASCII folding is per-byte.
pub(super) fn cmp_ascii_ci(a: &str, b: &str) -> std::cmp::Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    for (x, y) in a.iter().zip(b) {
        let (x, y) = (x.to_ascii_lowercase(), y.to_ascii_lowercase());
        if x != y {
            return x.cmp(&y);
        }
    }
    a.len().cmp(&b.len())
}

fn sort_ls_entries(entries: &mut [LsEntry], opts: LsOpts) {
    entries.sort_by(|a, b| {
        let ord = if opts.sort_size {
            b.2.len().cmp(&a.2.len()).then_with(|| a.0.cmp(&b.0))
        } else if opts.sort_time {
            let ta = a.2.modified().unwrap_or(UNIX_EPOCH);
            let tb = b.2.modified().unwrap_or(UNIX_EPOCH);
            tb.cmp(&ta).then_with(|| a.0.cmp(&b.0))
        } else {
            cmp_ascii_ci(&a.0, &b.0)
        };
        if opts.reverse { ord.reverse() } else { ord }
    });
}

fn ls_is_executable(name: &str, meta: &fs::Metadata) -> bool {
    if cfg!(windows) {
        let Some(ext) = Path::new(name).extension().and_then(|e| e.to_str()) else {
            return false;
        };
        matches!(
            ext.to_ascii_lowercase().as_str(),
            "exe" | "cmd" | "bat" | "com" | "ps1"
        )
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            (meta.permissions().mode() & 0o111) != 0
        }
        #[cfg(not(unix))]
        {
            let _ = (name, meta);
            false
        }
    }
}

fn format_ls_entry(
    out: &mut String,
    name: &str,
    meta: &fs::Metadata,
    entry_is_sym: bool,
    opts: LsOpts,
    fmt: &LsFmt,
) {
    let is_sym = (opts.long || opts.classify) && entry_is_sym;
    let suffix = if opts.classify {
        if is_sym {
            "@"
        } else if meta.is_dir() {
            "/"
        } else if ls_is_executable(name, meta) {
            "*"
        } else {
            ""
        }
    } else if opts.slash && meta.is_dir() {
        "/"
    } else {
        ""
    };
    if !opts.long {
        out.push_str(&format!("{name}{suffix}\n"));
        return;
    }

    let kind = if meta.is_dir() {
        'd'
    } else if is_sym || meta.is_symlink() {
        'l'
    } else {
        '-'
    };
    let ro = if meta.permissions().readonly() {
        "r-x"
    } else {
        "rwx"
    };
    let size_str = if opts.human {
        format_human_size(meta.len())
    } else {
        meta.len().to_string()
    };
    let mtime = meta
        .modified()
        .ok()
        .map(|st| format_ls_mtime(st, fmt.now_secs))
        .unwrap_or_else(|| "??? ?? ??:??".to_string());
    // GNU field order: perms, links, owner, group, size, mtime, name — so
    // `awk '{print $5}'` reads the size exactly like on Linux.
    let owner = &fmt.owner;
    out.push_str(&format!(
        "{kind}{ro}{ro}{ro} 1 {owner} group {size_str:>8} {mtime} {name}{suffix}\n"
    ));
}

fn format_human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes}B")
    } else {
        format!("{size:.1}{}", UNITS[unit])
    }
}

/// Decompose UTC epoch seconds into `(year, month, day, hour, minute, second)`.
pub(crate) fn utc_ymdhms_from_secs(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m, d, hour, min, sec)
}

const MONTH_ABBR: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// GNU `ls -l` local mtime: `Mon DD HH:MM` within the last ~6 months,
/// otherwise `Mon DD  YYYY` (also for timestamps in the future).
fn format_ls_mtime(st: SystemTime, now_secs: i64) -> String {
    let secs = match st.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    let (y, m, d, hour, min, ..) = crate::builtins_text::local_ymdhms_from_secs(secs);
    let mon = MONTH_ABBR[(m as usize).clamp(1, 12) - 1];
    const SIX_MONTHS_SECS: i64 = 31_556_952 / 2;
    if secs <= now_secs && now_secs - secs < SIX_MONTHS_SECS {
        format!("{mon} {d:>2} {hour:02}:{min:02}")
    } else {
        format!("{mon} {d:>2} {y:>5}")
    }
}

// ============================================================================
// Built-in: `cat`
// ============================================================================

pub(super) const CAT_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("number_all", Some('n'), Some("number")),
    FlagSpec::flag("number_nonblank", Some('b'), Some("number-nonblank")),
    FlagSpec::flag("squeeze_blank", Some('s'), Some("squeeze-blank")),
];

pub(super) struct CatCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for CatCommand {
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
                run_cat_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

/// Writes `bytes` to `stdout`, reporting real I/O errors (such as Win32 lock violations or disk
/// full) to `stderr` while treating closed downstream pipes as a clean stop.
/// Returns `Ok(())` on success, `Err(true)` on normal broken pipe, `Err(false)` on real error.
fn write_stdout_checked(
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
    cmd_name: &str,
    bytes: &[u8],
) -> Result<(), bool> {
    match stdout.write_all(bytes) {
        Ok(()) => Ok(()),
        Err(e) => {
            let is_pipe = matches!(stdout, ShellPipeWriter::OsPipe(_));
            if is_pipe
                && (e.kind() == io::ErrorKind::BrokenPipe
                    || matches!(e.raw_os_error(), Some(109 | 232)))
            {
                Err(true)
            } else {
                let _ = stderr.write_line(&format!("{cmd_name}: write error: {e}"));
                Err(false)
            }
        }
    }
}

pub(super) fn run_cat_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("cat", CAT_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => {
            let _ = stderr.write_line(&msg);
            return 1;
        }
    };
    let number_all = parsed.has("number_all");
    let number_nonblank = parsed.has("number_nonblank");
    let squeeze_blank = parsed.has("squeeze_blank");
    let mut files = parsed.into_positionals();
    if files.is_empty() {
        files.push("-".to_string());
    }

    let mut exit_code = 0;
    let mut line_num = 1usize;
    let mut prev_blank = false;

    for path_str in files {
        if is_null_device(&path_str) {
            // Virtual empty file: contributes no bytes and no lines.
            continue;
        }
        if !number_all && !number_nonblank && !squeeze_blank {
            if path_str == "-" {
                let mut r = PipeReadAdapter(stdin.clone());
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    match r.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Err(is_bp) =
                                write_stdout_checked(stdout, stderr, "cat", &buf[..n])
                            {
                                if !is_bp {
                                    exit_code = 1;
                                }
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("cat: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
            } else {
                let full = match ctx.resolve_path(cwd, &path_str, PathAccess::Read) {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
                        exit_code = 1;
                        continue;
                    }
                };
                match File::open(&full) {
                    Ok(mut f) => {
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            match f.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if let Err(is_bp) =
                                        write_stdout_checked(stdout, stderr, "cat", &buf[..n])
                                    {
                                        if !is_bp {
                                            exit_code = 1;
                                        }
                                        break;
                                    }
                                }
                                Err(e) => {
                                    let _ = stderr.write_line(&format!("cat: {path_str}: {e}"));
                                    exit_code = 1;
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let _ = stderr.write_line(&format!("cat: {path_str}: {e}"));
                        exit_code = 1;
                    }
                }
            }
            continue;
        }

        let reader: Box<dyn BufRead> = if path_str == "-" {
            Box::new(BufReader::with_capacity(64 * 1024, PipeReadAdapter(stdin.clone())))
        } else {
            let full = match ctx.resolve_path(cwd, &path_str, PathAccess::Read) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    exit_code = 1;
                    continue;
                }
            };
            match File::open(&full) {
                Ok(f) => Box::new(BufReader::with_capacity(64 * 1024, f)),
                Err(e) => {
                    let _ = stderr.write_line(&format!("cat: {path_str}: {e}"));
                    exit_code = 1;
                    continue;
                }
            }
        };

        let mut reader = reader;
        let mut raw_line = Vec::new();
        loop {
            raw_line.clear();
            match reader.read_until(b'\n', &mut raw_line) {
                Ok(0) => break,
                Ok(_) => {
                    let is_blank = raw_line == b"\n" || raw_line == b"\r\n";
                    if squeeze_blank && is_blank && prev_blank {
                        continue;
                    }
                    prev_blank = is_blank;
                    let write_res = if number_nonblank {
                        if is_blank {
                            write_stdout_checked(stdout, stderr, "cat", &raw_line)
                        } else {
                            let prefix = format!("{line_num:6}\t");
                            line_num += 1;
                            write_stdout_checked(stdout, stderr, "cat", prefix.as_bytes())
                                .and_then(|()| write_stdout_checked(stdout, stderr, "cat", &raw_line))
                        }
                    } else if number_all {
                        let prefix = format!("{line_num:6}\t");
                        line_num += 1;
                        write_stdout_checked(stdout, stderr, "cat", prefix.as_bytes())
                            .and_then(|()| write_stdout_checked(stdout, stderr, "cat", &raw_line))
                    } else {
                        write_stdout_checked(stdout, stderr, "cat", &raw_line)
                    };
                    if let Err(is_bp) = write_res {
                        if !is_bp {
                            exit_code = 1;
                        }
                        break;
                    }
                }
                Err(e) => {
                    let _ = stderr.write_line(&format!("cat: {path_str}: {e}"));
                    exit_code = 1;
                    break;
                }
            }
        }
    }

    exit_code
}

// ============================================================================
// Built-in: `head` & `tail`
// ============================================================================

pub(super) const HEAD_TAIL_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("quiet", Some('q'), Some("quiet")).with_aliases(&["silent"]),
    FlagSpec::flag("verbose", Some('v'), Some("verbose")),
    FlagSpec::str("lines", Some('n'), Some("lines")),
    FlagSpec::str("bytes", Some('c'), Some("bytes")),
];

pub(super) struct HeadCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for HeadCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        execute_head_or_tail(context, self.ctx.clone(), true)
    }
}

pub(super) struct TailCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for TailCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        execute_head_or_tail(context, self.ctx.clone(), false)
    }
}

pub(super) enum SliceCount {
    Lines(usize),
    ExceptLast(usize),
    FromLine(usize),
    Bytes(usize),
    BytesExceptLast(usize),
    FromByte(usize),
}

/// A count of `head` and `tail`: digits and a unit such as `K` (1024) or `kB` (1000).
fn count_with_unit(text: &str) -> Option<usize> {
    let end = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
    let unit = match &text[end..] {
        "" => 1,
        "b" => 512,
        "kB" | "KB" => 1000,
        "k" | "K" | "kiB" | "KiB" => 1 << 10,
        "mB" | "MB" => 1_000_000,
        "m" | "M" | "miB" | "MiB" => 1 << 20,
        "GB" => 1_000_000_000,
        "G" | "GiB" => 1 << 30,
        "TB" => 1_000_000_000_000,
        "T" | "TiB" => 1 << 40,
        _ => return None,
    };
    let number = if end == 0 && !text.is_empty() { "1" } else { &text[..end] };
    Some(number.parse::<usize>().ok()?.saturating_mul(unit))
}

pub(super) fn parse_slice_line_count(is_head: bool, v: &str) -> Result<SliceCount, String> {
    let (sign, digits) = match v.as_bytes().first() {
        Some(sign @ (b'-' | b'+')) => (*sign, &v[1..]),
        _ => (b' ', v),
    };
    let has_number = sign != b'+' || digits.starts_with(|c: char| c.is_ascii_digit());
    let n = count_with_unit(digits).filter(|_| has_number);
    let n = n.ok_or_else(|| format!("invalid line count '{v}'"))?;
    Ok(match sign {
        b'-' if is_head => SliceCount::ExceptLast(n),
        b'+' if !is_head => SliceCount::FromLine(n.max(1)),
        _ => SliceCount::Lines(n),
    })
}

/// How much `head` or `tail` shows. The last of several counts is the one that counts.
fn slice_count(parsed: &crate::args::ParsedArgs, is_head: bool) -> Result<SliceCount, String> {
    let mut count = SliceCount::Lines(10);
    if let Some(num) = parsed.dash_number() {
        count = match num.parse::<usize>() {
            Ok(n) => SliceCount::Lines(n),
            Err(_) => return Err(format!("invalid count '-{num}'")),
        };
    }
    for (id, val) in parsed.occurrences() {
        match (id, val) {
            ("lines", ParsedValue::Str(v)) => count = parse_slice_line_count(is_head, v)?,
            ("bytes", ParsedValue::Str(v)) => {
                count = match parse_slice_line_count(is_head, v) {
                    Ok(SliceCount::ExceptLast(n)) => SliceCount::BytesExceptLast(n),
                    Ok(SliceCount::FromLine(n)) => SliceCount::FromByte(n),
                    Ok(SliceCount::Lines(n)) => SliceCount::Bytes(n),
                    _ => return Err(format!("invalid number of bytes: '{v}'")),
                }
            }
            _ => {}
        }
    }
    Ok(count)
}

/// Whether `-n 0` or `-c 0` asks for nothing, so that the input stays as it is.
pub(super) fn wants_nothing(parsed: &crate::args::ParsedArgs, is_head: bool) -> bool {
    let count = slice_count(parsed, is_head);
    matches!(count, Ok(SliceCount::Lines(0) | SliceCount::Bytes(0)))
}

fn execute_head_or_tail(
    context: ShellCommandContext,
    ctx: ExecCtx,
    is_head: bool,
) -> LocalBoxFuture<'static, ExecuteResult> {
    async move {
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let stdin = context.stdin;
        let mut stdout = context.stdout;
        let mut stderr = context.stderr;
        let code = tokio::task::spawn_blocking(move || {
            run_head_or_tail_sync(is_head, &args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
        })
        .await
        .unwrap_or(1);
        ExecuteResult::from_exit_code(code)
    }
    .boxed_local()
}

fn stream_file_tail_from<R: Read>(
    file: &mut R,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
    cmd_name: &str,
    abort_flag: &std::sync::atomic::AtomicBool,
) -> Result<(), i32> {
    let mut buf = [0u8; 64 * 1024];
    loop {
        if abort_flag.load(Ordering::Relaxed) {
            return Err(124);
        }
        match file.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(got) => {
                if stdout.write_all(&buf[..got]).is_err() {
                    return Ok(());
                }
            }
            Err(e) => {
                let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                return Err(1);
            }
        }
    }
}

fn try_tail_seek_regular_file(
    file: &mut File,
    count: &SliceCount,
    abort_flag: &std::sync::atomic::AtomicBool,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> Option<i32> {
    let file_len = file.seek(SeekFrom::End(0)).ok()?;
    match count {
        SliceCount::Bytes(n) => {
            if *n == 0 || file_len == 0 {
                return Some(0);
            }
            let start = file_len.saturating_sub(*n as u64);
            if file.seek(SeekFrom::Start(start)).is_err() {
                return None;
            }
            match stream_file_tail_from(file, stdout, stderr, "tail", abort_flag) {
                Ok(()) => Some(0),
                Err(code) => Some(code),
            }
        }
        SliceCount::Lines(n) => {
            if *n == 0 || file_len == 0 {
                return Some(0);
            }
            const CHUNK_SIZE: u64 = 64 * 1024;
            let mut buf = vec![0u8; CHUNK_SIZE as usize];
            let mut pos = file_len;
            let mut newlines_seen = 0usize;
            let mut start_offset = 0u64;
            let mut found = false;

            while pos > 0 {
                if abort_flag.load(Ordering::Relaxed) {
                    return Some(124);
                }
                let read_start = pos.saturating_sub(CHUNK_SIZE);
                let chunk_len = (pos - read_start) as usize;
                if file.seek(SeekFrom::Start(read_start)).is_err() {
                    return None;
                }
                if let Err(e) = file.read_exact(&mut buf[..chunk_len]) {
                    let _ = stderr.write_line(&format!("tail: {e}"));
                    return Some(1);
                }
                let mut slice = &buf[..chunk_len];
                if pos == file_len && slice.last() == Some(&b'\n') {
                    slice = &slice[..slice.len() - 1];
                }
                for rel_idx in memchr::memchr_iter(b'\n', slice).rev() {
                    newlines_seen += 1;
                    if newlines_seen == *n {
                        start_offset = read_start + rel_idx as u64 + 1;
                        found = true;
                        break;
                    }
                }
                if found {
                    break;
                }
                pos = read_start;
            }

            if file.seek(SeekFrom::Start(start_offset)).is_err() {
                return None;
            }
            match stream_file_tail_from(file, stdout, stderr, "tail", abort_flag) {
                Ok(()) => Some(0),
                Err(code) => Some(code),
            }
        }
        _ => None,
    }
}

pub(super) fn run_head_or_tail_sync(
    is_head: bool,
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let cmd_name = if is_head { "head" } else { "tail" };
    let parsed = match PosixArgParser::parse(
        cmd_name,
        HEAD_TAIL_FLAGS,
        args,
        ParseOptions {
            allow_dash_number: true,
            ..Default::default()
        },
    ) {
        Ok(p) => p,
        Err(msg) => {
            let _ = stderr.write_line(&msg);
            return 1;
        }
    };

    let count = match slice_count(&parsed, is_head) {
        Ok(count) => count,
        Err(msg) => {
            let _ = stderr.write_line(&format!("{cmd_name}: {msg}"));
            return 1;
        }
    };

    if !is_head && matches!(count, SliceCount::Lines(0) | SliceCount::Bytes(0)) {
        return 0;
    }
    let quiet = parsed.has("quiet");
    let verbose = parsed.has("verbose");
    let mut files = parsed.into_positionals();
    if files.is_empty() {
        files.push("-".to_string());
    }

    let show_headers = verbose || (!quiet && files.len() > 1);
    let mut exit_code = 0;

    for (idx, path_str) in files.iter().enumerate() {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return 124;
        }
        let mut wrote_header = false;
        let stdin_start_pos: Option<u64> = if is_head && path_str == "-" {
            match &stdin {
                ShellPipeReader::StdFile(f) => (&*f).stream_position().ok(),
                ShellPipeReader::OsPipe(_) => None,
            }
        } else {
            None
        };
        let mut reader: Box<dyn BufRead> = if path_str == "-" {
            Box::new(BufReader::with_capacity(64 * 1024, PipeReadAdapter(stdin.clone())))
        } else if is_null_device(path_str) {
            Box::new(io::empty())
        } else {
            let full = match ctx.resolve_path(cwd, path_str, PathAccess::Read) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    exit_code = 1;
                    continue;
                }
            };
            let mut f = match File::open(&full) {
                Ok(f) => f,
                Err(e) => {
                    let _ = stderr.write_line(&format!("{cmd_name}: {path_str}: {e}"));
                    exit_code = 1;
                    continue;
                }
            };
            if !is_head && matches!(count, SliceCount::Lines(_) | SliceCount::Bytes(_)) {
                if f.metadata().is_ok_and(|m| m.is_file()) {
                    if show_headers {
                        if idx > 0 {
                            let _ = stdout.write_all(b"\n");
                        }
                        let _ = stdout.write_line(&format!("==> {path_str} <=="));
                        wrote_header = true;
                    }
                    match try_tail_seek_regular_file(
                        &mut f,
                        &count,
                        &ctx.stats.abort_flag,
                        stdout,
                        stderr,
                    ) {
                        Some(124) => return 124,
                        Some(0) => continue,
                        Some(code) => {
                            exit_code = code;
                            continue;
                        }
                        None => {
                            let _ = f.seek(SeekFrom::Start(0));
                            Box::new(BufReader::with_capacity(64 * 1024, f))
                        }
                    }
                } else {
                    Box::new(BufReader::with_capacity(64 * 1024, f))
                }
            } else {
                Box::new(BufReader::with_capacity(64 * 1024, f))
            }
        };

        if show_headers && !wrote_header {
            if idx > 0 {
                let _ = stdout.write_all(b"\n");
            }
            let title = if path_str == "-" { "standard input" } else { path_str.as_str() };
            let _ = stdout.write_line(&format!("==> {title} <=="));
        }

        match (&count, is_head) {
            (SliceCount::Lines(n), true) => {
                let mut line = Vec::new();
                let mut consumed: u64 = 0;
                let mut read_ok = true;
                for _ in 0..*n {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    line.clear();
                    match reader.read_until(b'\n', &mut line) {
                        Ok(0) => break,
                        Ok(got) => {
                            consumed += got as u64;
                            let _ = stdout.write_all(&line);
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            read_ok = false;
                            break;
                        }
                    }
                }
                if read_ok {
                    if let (Some(sp), ShellPipeReader::StdFile(f)) = (stdin_start_pos, &stdin) {
                        let _ = (&*f).seek(SeekFrom::Start(sp + consumed));
                    }
                }
            }
            (SliceCount::Bytes(n), true) => {
                let mut remaining = *n;
                let mut consumed: u64 = 0;
                let mut read_ok = true;
                let mut buf = [0u8; 8192];
                while remaining > 0 {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    let to_read = remaining.min(buf.len());
                    match reader.read(&mut buf[..to_read]) {
                        Ok(0) => break,
                        Ok(got) => {
                            consumed += got as u64;
                            let _ = stdout.write_all(&buf[..got]);
                            remaining -= got;
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            read_ok = false;
                            break;
                        }
                    }
                }
                if read_ok {
                    if let (Some(sp), ShellPipeReader::StdFile(f)) = (stdin_start_pos, &stdin) {
                        let _ = (&*f).seek(SeekFrom::Start(sp + consumed));
                    }
                }
            }
            (SliceCount::ExceptLast(0), true) => {
                if let Err(code) = stream_file_tail_from(
                    &mut reader,
                    stdout,
                    stderr,
                    cmd_name,
                    &ctx.stats.abort_flag,
                ) {
                    if code == 124 {
                        return code;
                    }
                    exit_code = code;
                }
            }
            (SliceCount::Lines(n), false) | (SliceCount::ExceptLast(n), true) => {
                if *n == 0 {
                    continue;
                }
                let mut ring: VecDeque<Vec<u8>> = VecDeque::with_capacity((*n).min(1024));
                let mut line = Vec::new();
                loop {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    line.clear();
                    match reader.read_until(b'\n', &mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            let mut next = Vec::new();
                            if ring.len() == *n {
                                next = ring.pop_front().unwrap();
                                if is_head && stdout.write_all(&next).is_err() {
                                    return exit_code;
                                }
                            }
                            ring.push_back(line);
                            line = next;
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
                if is_head {
                    continue;
                }
                for l in ring {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    let _ = stdout.write_all(&l);
                }
            }
            (SliceCount::FromLine(start_line), false) => {
                let mut cur = 1usize;
                let mut line = Vec::new();
                loop {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    line.clear();
                    match reader.read_until(b'\n', &mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            if cur >= *start_line {
                                let _ = stdout.write_all(&line);
                            }
                            cur += 1;
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
            }
            (SliceCount::Bytes(n), false) => {
                if *n == 0 {
                    continue;
                }
                let mut ring: VecDeque<u8> = VecDeque::with_capacity((*n).min(65536));
                let mut buf = [0u8; 8192];
                loop {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(got) => {
                            for &b in &buf[..got] {
                                if ring.len() == *n {
                                    ring.pop_front();
                                }
                                ring.push_back(b);
                            }
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
                let (s1, s2) = ring.as_slices();
                let _ = stdout.write_all(s1);
                let _ = stdout.write_all(s2);
            }
            (SliceCount::BytesExceptLast(n) | SliceCount::FromByte(n), _) => {
                // `head` holds the last bytes back, `tail` skips the first ones.
                let mut skip = if is_head { 0 } else { n - 1 };
                let hold = if is_head { *n } else { 0 };
                let mut held: Vec<u8> = Vec::new();
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    let got = match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(got) => got,
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    };
                    let skipped = skip.min(got);
                    skip -= skipped;
                    held.extend_from_slice(&buf[skipped..got]);
                    let ready = held.len().saturating_sub(hold);
                    if ready > 0 && stdout.write_all(&held[..ready]).is_err() {
                        return exit_code;
                    }
                    held.drain(..ready);
                }
            }
            (SliceCount::FromLine(_), true) | (SliceCount::ExceptLast(_), false) => unreachable!(),
        }
    }

    exit_code
}

// ============================================================================
// Built-in: `wc`
// ============================================================================

pub(super) const WC_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("lines", Some('l'), Some("lines")),
    FlagSpec::flag("words", Some('w'), Some("words")),
    FlagSpec::flag("bytes", Some('c'), Some("bytes")),
    FlagSpec::flag("chars", Some('m'), Some("chars")),
    FlagSpec::flag("max_line", Some('L'), Some("max-line-length")),
];

pub(super) struct WcCommand {
    pub ctx: ExecCtx,
}

#[derive(Default, Clone, Copy)]
struct WcCounts {
    directory: bool,
    lines: usize,
    words: usize,
    bytes: usize,
    chars: usize,
    max_line: usize,
}

impl ShellCommand for WcCommand {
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
                run_wc_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(super) fn run_wc_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("wc", WC_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => {
            let _ = stderr.write_line(&msg);
            return 1;
        }
    };
    let mut show_l = parsed.has("lines");
    let mut show_w = parsed.has("words");
    let mut show_c = parsed.has("bytes");
    let show_m = parsed.has("chars");
    let show_max = parsed.has("max_line");

    if !show_l && !show_w && !show_c && !show_m && !show_max {
        show_l = true;
        show_w = true;
        show_c = true;
    }

    let mut files = parsed.into_positionals();
    let is_stdin_only = files.is_empty();
    if is_stdin_only {
        files.push("-".to_string());
    }

    let mut total = WcCounts::default();
    let mut rows: Vec<(WcCounts, Option<String>)> = Vec::new();
    let mut exit_code = 0;
    let parallel = files.len() > 1 && files.iter().all(|f| f != "-");
    if parallel {
        let mut loaded: Vec<Result<WcCounts, String>> =
            if !ctx.stats.ephemeral && show_l && !show_w && !show_m && !show_max {
                // Fast batch path for `wc -l` / `wc -l -c`: resolve paths and query cached
                // line counts in ONE lock-free pass (avoids spawning threads on cache hits!).
                let resolved: Vec<Result<PathBuf, String>> = files
                    .iter()
                    .map(|f| ctx.resolve_path(cwd, f, PathAccess::Read))
                    .collect();
                let cached_hits = workspace_cache::global().batch_get_cached_line_counts(&resolved);
                let mut out: Vec<Option<Result<WcCounts, String>>> = vec![None; files.len()];
                let mut misses: Vec<usize> = Vec::new();
                for (i, (res_path, hit)) in resolved.iter().zip(cached_hits).enumerate() {
                    if is_null_device(&files[i]) {
                        out[i] = Some(Ok(WcCounts::default()));
                        continue;
                    }
                    match (res_path, hit) {
                        (Err(msg), _) => out[i] = Some(Err(msg.clone())),
                        (Ok(_), Some((lines, bytes))) => {
                            out[i] = Some(Ok(WcCounts {
                                lines,
                                bytes,
                                ..Default::default()
                            }));
                        }
                        (Ok(_), None) => misses.push(i),
                    }
                }
                if misses.len() >= 16 {
                    let n = std::thread::available_parallelism()
                        .map(|p| p.get())
                        .unwrap_or(4)
                        .min(misses.len())
                        .max(1);
                    let mut miss_results: Vec<(usize, Result<WcCounts, String>)> =
                        Vec::with_capacity(misses.len());
                    std::thread::scope(|scope| {
                        let mut jobs = Vec::new();
                        for chunk in misses.chunks(misses.len().div_ceil(n)) {
                            jobs.push(scope.spawn(|| {
                                chunk
                                    .iter()
                                    .map(|&idx| {
                                        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                            return (idx, Err("wc: aborted".to_string()));
                                        }
                                        let full = resolved[idx].as_ref().unwrap();
                                        let res = count_wc_file(
                                            full,
                                            &files[idx],
                                            show_l,
                                            show_w,
                                            show_c,
                                            show_m,
                                            show_max,
                                            false,
                                            Some(&ctx.stats.abort_flag),
                                        );
                                        (idx, res)
                                    })
                                    .collect::<Vec<_>>()
                            }));
                        }
                        for job in jobs {
                            miss_results.extend(
                                job.join().unwrap_or_else(|e| std::panic::resume_unwind(e)),
                            );
                        }
                    });
                    for (idx, res) in miss_results {
                        out[idx] = Some(res);
                    }
                } else {
                    for idx in misses {
                        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                            out[idx] = Some(Err("wc: aborted".to_string()));
                            continue;
                        }
                        let full = resolved[idx].as_ref().unwrap();
                        out[idx] = Some(count_wc_file(
                            full,
                            &files[idx],
                            show_l,
                            show_w,
                            show_c,
                            show_m,
                            show_max,
                            false,
                            Some(&ctx.stats.abort_flag),
                        ));
                    }
                }
                out.into_iter()
                    .map(|o| o.unwrap_or_else(|| Err("wc: internal error".to_string())))
                    .collect()
            } else {
                let n = std::thread::available_parallelism()
                    .map(|p| p.get())
                    .unwrap_or(4)
                    .min(files.len())
                    .max(1);
                let mut acc = Vec::new();
                std::thread::scope(|scope| {
                    let mut jobs = Vec::new();
                    for c in files.chunks(files.len().div_ceil(n)) {
                        jobs.push(scope.spawn(|| {
                            c.iter()
                                .map(|f| -> Result<WcCounts, String> {
                                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                        return Err("wc: aborted".to_string());
                                    }
                                    if is_null_device(f) {
                                        return Ok(WcCounts::default());
                                    }
                                    let full = ctx.resolve_path(cwd, f, PathAccess::Read)?;
                                    count_wc_file(
                                        &full,
                                        f,
                                        show_l,
                                        show_w,
                                        show_c,
                                        show_m,
                                        show_max,
                                        !ctx.stats.ephemeral,
                                        Some(&ctx.stats.abort_flag),
                                    )
                                })
                                .collect::<Vec<_>>()
                        }));
                    }
                    for job in jobs {
                        acc.extend(job.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
                    }
                });
                acc
            };
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return 124;
        }
        for (f, res) in files.iter().zip(loaded.drain(..)) {
            match res {
                Ok(c) => {
                    total.lines += c.lines;
                    total.words += c.words;
                    total.bytes += c.bytes;
                    total.chars += c.chars;
                    total.max_line = total.max_line.max(c.max_line);
                    rows.push((c, Some(f.clone())));
                }
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    exit_code = 1;
                }
            }
        }
    }
    if !parallel {
        for f in &files {
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return 124;
            }
            let counts = if f == "-" {
                let mut r = PipeReadAdapter(stdin.clone());
                match count_wc_reader(
                    &mut r,
                    f,
                    show_w,
                    show_m,
                    show_max,
                    Some(&ctx.stats.abort_flag),
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return 124,
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
                        exit_code = 1;
                        continue;
                    }
                }
            } else if is_null_device(f) {
                WcCounts::default()
            } else {
                let full = match ctx.resolve_path(cwd, f, PathAccess::Read) {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
                        exit_code = 1;
                        continue;
                    }
                };
                match count_wc_file(
                    &full,
                    f,
                    show_l,
                    show_w,
                    show_c,
                    show_m,
                    show_max,
                    !ctx.stats.ephemeral,
                    Some(&ctx.stats.abort_flag),
                ) {
                    Ok(c) => c,
                    Err(msg) => {
                        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                            return 124;
                        }
                        let _ = stderr.write_line(&msg);
                        exit_code = 1;
                        continue;
                    }
                }
            };
            total.lines += counts.lines;
            total.words += counts.words;
            total.bytes += counts.bytes;
            total.chars += counts.chars;
            total.max_line = total.max_line.max(counts.max_line);
            rows.push((counts, if is_stdin_only { None } else { Some(f.clone()) }));
        }
    }

    let multi = files.len() > 1;
    let only_one_metric = [show_l, show_w, show_c, show_m, show_max]
        .iter()
        .filter(|&&b| b)
        .count()
        == 1;
    // Like GNU `wc`: every column is as wide as the total size of the files, and at least 7
    // when an input is not a regular file and has no size to look up.
    let has_unsized_input = rows.iter().any(|(counts, _)| counts.directory)
        || files.iter().any(|f| match f.as_str() {
            "-" => !matches!(&stdin, ShellPipeReader::StdFile(file)
            if file.metadata().is_ok_and(|m| m.is_file())),
            f => is_null_device(f),
        });
    let width = if !multi && only_one_metric {
        1
    } else {
        let digits = total.bytes.to_string().len();
        digits.max(if has_unsized_input { 7 } else { 1 })
    };

    for (counts, name) in &rows {
        if counts.directory {
            let _ = stderr.write_line(&format!(
                "wc: {}: Is a directory",
                name.as_deref().unwrap_or_default()
            ));
            exit_code = 1;
        }
        let line = format_wc_row(
            *counts,
            name.as_deref(),
            show_l,
            show_w,
            show_c,
            show_m,
            show_max,
            width,
        );
        let _ = stdout.write_line(&line);
    }
    if multi {
        let line = format_wc_row(
            total,
            Some("total"),
            show_l,
            show_w,
            show_c,
            show_m,
            show_max,
            width,
        );
        let _ = stdout.write_line(&line);
    }

    exit_code
}

struct WcCounter {
    counts: WcCounts,
    need_words: bool,
    need_chars: bool,
    need_max: bool,
    in_word: bool,
    cur_line_len: usize,
    utf8_tail: [u8; 4],
    utf8_tail_len: usize,
}

impl WcCounter {
    fn new(need_words: bool, need_chars: bool, need_max: bool) -> Self {
        Self {
            counts: WcCounts::default(),
            need_words,
            need_chars,
            need_max,
            in_word: false,
            cur_line_len: 0,
            utf8_tail: [0u8; 4],
            utf8_tail_len: 0,
        }
    }

    fn is_incomplete_utf8_prefix(bytes: &[u8]) -> bool {
        if bytes.is_empty() || bytes.len() > 3 {
            return false;
        }
        let expected_len = match bytes[0] {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return false,
        };
        if bytes.len() >= expected_len {
            return false;
        }
        if bytes.len() >= 2 {
            match (bytes[0], bytes[1]) {
                (0xE0, 0xA0..=0xBF)
                | (0xE1..=0xEC, 0x80..=0xBF)
                | (0xED, 0x80..=0x9F)
                | (0xEE..=0xEF, 0x80..=0xBF)
                | (0xF0, 0x90..=0xBF)
                | (0xF1..=0xF3, 0x80..=0xBF)
                | (0xF4, 0x80..=0x8F) => {}
                _ => return false,
            }
        }
        bytes[1..].iter().all(|&b| (0x80..=0xBF).contains(&b))
    }

    fn count_utf8_chunk(&mut self, mut chunk: &[u8]) {
        if self.utf8_tail_len > 0 {
            let orig_tail_len = self.utf8_tail_len;
            let mut consumed = 0usize;
            while self.utf8_tail_len < 4 && consumed < chunk.len() {
                self.utf8_tail[self.utf8_tail_len] = chunk[consumed];
                self.utf8_tail_len += 1;
                consumed += 1;
                match std::str::from_utf8(&self.utf8_tail[..self.utf8_tail_len]) {
                    Ok(s) => {
                        self.counts.chars += s.chars().count();
                        self.utf8_tail_len = 0;
                        chunk = &chunk[consumed..];
                        break;
                    }
                    Err(e) => {
                        if let Some(err_len) = e.error_len() {
                            // Emit 1 replacement char for the invalid maximal subpart and
                            // advance past any bytes of that subpart taken from `chunk`.
                            self.counts.chars += 1;
                            self.utf8_tail_len = 0;
                            let advance = err_len.saturating_sub(orig_tail_len);
                            chunk = &chunk[advance..];
                            break;
                        }
                        // Still incomplete UTF-8 prefix; keep reading bytes from chunk.
                    }
                }
            }
            if self.utf8_tail_len > 0 {
                return;
            }
        }

        let mut iter = chunk.utf8_chunks().peekable();
        while let Some(c) = iter.next() {
            self.counts.chars += c.valid().chars().count();
            if !c.invalid().is_empty() {
                if iter.peek().is_none() && Self::is_incomplete_utf8_prefix(c.invalid()) {
                    let inv = c.invalid();
                    self.utf8_tail[..inv.len()].copy_from_slice(inv);
                    self.utf8_tail_len = inv.len();
                } else {
                    self.counts.chars += 1;
                }
            }
        }
    }

    fn update(&mut self, chunk: &[u8]) {
        self.counts.bytes += chunk.len();
        self.counts.lines += memchr::memchr_iter(b'\n', chunk).count();
        if self.need_words || self.need_max {
            for &b in chunk {
                if self.need_max {
                    if b == b'\n' {
                        self.counts.max_line = self.counts.max_line.max(self.cur_line_len);
                        self.cur_line_len = 0;
                    } else if b == b'\t' {
                        self.cur_line_len += 8 - self.cur_line_len % 8;
                    } else if b >= b' ' && b != 0x7f && b & 0xc0 != 0x80 {
                        self.cur_line_len += 1;
                    }
                }
                if self.need_words {
                    if b.is_ascii_whitespace() {
                        self.in_word = false;
                    } else if !self.in_word {
                        self.in_word = true;
                        self.counts.words += 1;
                    }
                }
            }
        }
        if self.need_chars {
            self.count_utf8_chunk(chunk);
        }
    }

    fn finish(mut self) -> WcCounts {
        if self.need_max {
            self.counts.max_line = self.counts.max_line.max(self.cur_line_len);
        }
        if self.need_chars && self.utf8_tail_len > 0 {
            self.counts.chars += 1;
        }
        self.counts
    }
}

fn count_wc_reader<R: Read>(
    reader: &mut R,
    display: &str,
    need_words: bool,
    need_chars: bool,
    need_max: bool,
    abort_flag: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Option<WcCounts>, String> {
    let mut counter = WcCounter::new(need_words, need_chars, need_max);
    let mut buf = [0u8; 64 * 1024];
    loop {
        if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Ok(None);
        }
        match reader.read(&mut buf) {
            Ok(0) => return Ok(Some(counter.finish())),
            Ok(got) => counter.update(&buf[..got]),
            Err(e) => return Err(format!("wc: {display}: {e}")),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn count_wc_file(
    full: &Path,
    display: &str,
    need_lines: bool,
    need_words: bool,
    need_bytes: bool,
    need_chars: bool,
    need_max: bool,
    allow_index_cache: bool,
    abort_flag: Option<&std::sync::atomic::AtomicBool>,
) -> Result<WcCounts, String> {
    if need_bytes && !need_lines && !need_words && !need_chars && !need_max {
        if let Ok(meta) = fs::metadata(full) {
            if meta.is_file() {
                return Ok(WcCounts {
                    bytes: meta.len() as usize,
                    ..Default::default()
                });
            }
        }
    }
    if allow_index_cache && need_lines && !need_words && !need_chars && !need_max {
        if let Some((lines, bytes)) = workspace_cache::global().get_cached_line_count(full) {
            return Ok(WcCounts {
                lines,
                bytes,
                ..Default::default()
            });
        }
    }
    if let Some(cached) = workspace_cache::global().get_cached_bytes(full) {
        return count_wc(&cached, need_words, need_chars, need_max, abort_flag)
            .ok_or_else(|| "wc: aborted".to_string());
    }
    let mut file = match File::open(full) {
        Ok(file) => file,
        Err(_) if full.is_dir() => {
            return Ok(WcCounts {
                directory: true,
                ..Default::default()
            })
        }
        Err(e) => return Err(format!("wc: {display}: {e}")),
    };
    count_wc_reader(&mut file, display, need_words, need_chars, need_max, abort_flag)?
        .ok_or_else(|| "wc: aborted".to_string())
}

fn count_wc(
    data: &[u8],
    need_words: bool,
    need_chars: bool,
    need_max: bool,
    abort_flag: Option<&std::sync::atomic::AtomicBool>,
) -> Option<WcCounts> {
    let mut counter = WcCounter::new(need_words, need_chars, need_max);
    for chunk in data.chunks(65_536) {
        if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return None;
        }
        counter.update(chunk);
    }
    if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
        return None;
    }
    Some(counter.finish())
}

#[allow(clippy::too_many_arguments)]
fn format_wc_row(
    c: WcCounts,
    name: Option<&str>,
    show_l: bool,
    show_w: bool,
    show_c: bool,
    show_m: bool,
    show_max: bool,
    width: usize,
) -> String {
    let mut vals = Vec::new();
    if show_l {
        vals.push(c.lines);
    }
    if show_w {
        vals.push(c.words);
    }
    if show_m {
        vals.push(c.chars);
    }
    if show_c {
        vals.push(c.bytes);
    }
    if show_max {
        vals.push(c.max_line);
    }
    let mut out = vals
        .iter()
        .map(|v| format!("{v:>width$}"))
        .collect::<Vec<_>>()
        .join(" ");
    if let Some(n) = name {
        out.push(' ');
        out.push_str(n);
    }
    out
}

// ============================================================================
// `--root` Guarded Mutating Built-ins (`cd`, `mkdir`, `rm`, `cp`, `mv`)
// ============================================================================

pub(super) struct GuardedCdCommand {
    pub stats: Arc<ExecStats>,
    pub root: Option<PathBuf>,
}

type FsMutSyncFn = fn(&[String], &Path, &ExecCtx) -> (i32, String, String);

fn exec_blocking_fs_mut(
    context: ShellCommandContext,
    ctx: &ExecCtx,
    run: FsMutSyncFn,
) -> LocalBoxFuture<'static, ExecuteResult> {
    ctx.stats.used_builtin.store(true, Ordering::Relaxed);
    let ctx = ctx.clone();
    let args = arg_strings(&context.args);
    let cwd = context.state.cwd().clone();
    let mut stdout = context.stdout;
    let mut stderr = context.stderr;
    async move {
        let code = tokio::task::spawn_blocking(move || {
            let (c, out, err) = run(&args, &cwd, &ctx);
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

impl ShellCommand for GuardedCdCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        let root = self.root.clone();
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let home = context
            .state
            .get_var(OsStr::new("HOME"))
            .or_else(|| context.state.get_var(OsStr::new("USERPROFILE")))
            .cloned();
        let oldpwd = context.state.get_var(OsStr::new("OLDPWD")).cloned();
        let mut stdout = context.stdout;
        let mut stderr = context.stderr;
        async move {
            tokio::task::spawn_blocking(move || {
                if args.len() > 1 {
                    let _ = stderr.write_line("cd: too many arguments");
                    return ExecuteResult::from_exit_code(1);
                }
                let mut print_dir = false;
                let target = if args.is_empty() {
                    if let Some(ref r) = root {
                        r.clone()
                    } else if let Some(h) = home {
                        PathBuf::from(h)
                    } else {
                        let _ = stderr.write_line("cd: HOME not set");
                        return ExecuteResult::from_exit_code(1);
                    }
                } else if args[0] == "-" {
                    match oldpwd {
                        Some(old) if !old.is_empty() => {
                            print_dir = true;
                            PathBuf::from(old)
                        }
                        _ => {
                            let _ = stderr.write_line("cd: OLDPWD not set");
                            return ExecuteResult::from_exit_code(1);
                        }
                    }
                } else {
                    resolve_arg_path(&cwd, &args[0])
                };

                let clean = match root {
                    Some(ref r) => match check_path_within_root(r, &target) {
                        Ok(c) => c,
                        Err(msg) => {
                            let _ = stderr.write_line(&msg);
                            return ExecuteResult::from_exit_code(1);
                        }
                    },
                    None => canonicalize_clean(&target)
                        .unwrap_or_else(|_| normalize_lexical_components(&target)),
                };

                if !clean.is_dir() {
                    let _ = stderr.write_line(&format!("cd: {}: Not a directory", target.display()));
                    return ExecuteResult::from_exit_code(1);
                }
                if print_dir {
                    let _ = stdout.write_line(&clean.to_string_lossy());
                }
                ExecuteResult::Continue(
                    0,
                    vec![
                        EnvChange::SetEnvVar(OsString::from("OLDPWD"), cwd.into_os_string()),
                        EnvChange::Cd(clean),
                    ],
                    Vec::new(),
                )
            })
            .await
            .unwrap_or_else(|_| ExecuteResult::from_exit_code(1))
        }
        .boxed_local()
    }
}

pub(super) const MKDIR_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("parents", Some('p'), Some("parents")),
    FlagSpec::flag("verbose", Some('v'), Some("verbose")),
    // Windows has no permission bits to set.
    FlagSpec::str("mode", Some('m'), Some("mode")),
];

pub(super) struct GuardedMkdirCommand {
    pub ctx: ExecCtx,
}

pub(super) fn run_mkdir_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("mkdir", MKDIR_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
    };
    let parents = parsed.has("parents");
    let verbose = parsed.has("verbose");
    let paths = parsed.into_positionals();
    if paths.is_empty() {
        return (1, String::new(), "mkdir: missing operand\n".to_string());
    }
    let mut out = String::new();
    let mut code = 0;
    let mut err = String::new();
    for raw in paths {
        if raw.is_empty() {
            err.push_str("mkdir: cannot create directory '': No such file or directory\n");
            code = 1;
            continue;
        }
        if !parents && raw_trailing_dot_or_space_component(&raw).is_some() {
            err.push_str(&format!("mkdir: cannot create directory '{raw}': File exists\n"));
            code = 1;
            continue;
        }
        match ctx.resolve_path(cwd, &raw, PathAccess::Write) {
            Ok(clean) => {
                if let Err(e) = validate_safe_write_path_components(&clean, false) {
                    err.push_str(&format!("mkdir: {raw}: {e}\n"));
                    code = 1;
                    continue;
                }
                let raw_text = raw.trim_end_matches('/');
                let missing: Vec<&str> = raw_text
                    .char_indices()
                    .filter(|&(i, c)| parents && verbose && c == '/' && i > 0)
                    .map(|(i, _)| &raw_text[..i])
                    .chain([raw_text])
                    .filter(|part| verbose && !resolve_arg_path(cwd, part).exists())
                    .collect();
                let res = if parents {
                    fs::create_dir_all(&clean)
                } else {
                    fs::create_dir(&clean)
                };
                if res.is_ok() {
                    for part in missing {
                        out.push_str(&format!("mkdir: created directory '{part}'\n"));
                    }
                }
                if let Err(e) = res {
                    if parents {
                        workspace_cache::global().invalidate_file_mutation(&clean, true);
                        if let Some(parent) = clean.parent() {
                            if parent.exists() {
                                workspace_cache::global().invalidate_file_mutation(parent, true);
                            }
                        }
                    }
                    err.push_str(&format!("mkdir: {raw}: {e}\n"));
                    code = 1;
                } else {
                    workspace_cache::global().invalidate_file_mutation(&clean, true);
                }
            }
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
            }
        }
    }
    (code, out, err)
}

impl ShellCommand for GuardedMkdirCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        exec_blocking_fs_mut(context, &self.ctx, run_mkdir_sync)
    }
}

pub(super) const RM_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("recursive", Some('r'), Some("recursive")),
    FlagSpec::flag("recursive", Some('R'), None),
    FlagSpec::flag("force", Some('f'), Some("force")),
    FlagSpec::flag("dir", Some('d'), Some("dir")),
];

pub(super) struct GuardedRmCommand {
    pub ctx: ExecCtx,
}

fn trailing_dot_component(raw: &str) -> Option<&'static str> {
    raw_trailing_dot_or_space_component(raw)
}

pub(super) fn run_rm_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("rm", RM_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
    };
    let recursive = parsed.has("recursive");
    let force = parsed.has("force");
    let remove_empty_dirs = parsed.has("dir");
    let paths = parsed.into_positionals();
    if paths.is_empty() && !force {
        return (1, String::new(), "rm: missing operand\n".to_string());
    }
    let mut code = 0;
    let mut err = String::new();
    for raw in paths {
        if raw.is_empty() {
            if !force {
                err.push_str("rm: cannot remove '': No such file or directory\n");
                code = 1;
            }
            continue;
        }
        if trailing_dot_component(&raw).is_some() {
            err.push_str(&format!(
                "rm: refusing to remove '.' or '..' directory: skipping '{raw}'\n"
            ));
            code = 1;
            continue;
        }
        let clean = match ctx.resolve_path(cwd, &raw, PathAccess::Unlink) {
            Ok(c) => c,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        if let Err(e) = validate_safe_write_path_components(&clean, false) {
            err.push_str(&format!("rm: {raw}: {e}\n"));
            code = 1;
            continue;
        }
        if clean.parent().is_none() {
            err.push_str(&format!("rm: refusing to remove root directory '{raw}'\n"));
            code = 1;
            continue;
        }
        if let Some(ref root_dir) = ctx.root {
            if paths_equal_ci(root_dir, &clean) {
                err.push_str(&format!(
                    "[blocked by --root: cannot delete root directory '{raw}' (root: '{}')]\n",
                    root_dir.display()
                ));
                code = 1;
                continue;
            }
        }
        let meta = match fs::symlink_metadata(&clean) {
            Ok(m) => m,
            // An unmatched wildcard remains literal after shell expansion.
            // Windows reports an invalid name for it, rather than NotFound.
            Err(e)
                if force
                    && e.raw_os_error()
                        == Some(windows_sys::Win32::Foundation::ERROR_INVALID_NAME as i32)
                    && raw.contains(['*', '?']) =>
            {
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !force {
                    err.push_str(&format!("rm: {raw}: No such file or directory\n"));
                    code = 1;
                }
                continue;
            }
            Err(e) => {
                err.push_str(&format!("rm: {raw}: {e}\n"));
                code = 1;
                continue;
            }
        };
        let is_link = is_reparse_or_symlink(&meta);
        let canon_clean = if is_link {
            clean
                .parent()
                .and_then(|p| canonicalize_clean(p).ok())
                .and_then(|cp| clean.file_name().map(|n| cp.join(n)))
                .unwrap_or_else(|| normalize_lexical_components(&clean))
        } else {
            canonicalize_clean(&clean).unwrap_or_else(|_| normalize_lexical_components(&clean))
        };
        if meta.is_dir() && !is_link {
            workspace_cache::global().unwatch_root(&canon_clean);
        }
        workspace_cache::global().invalidate_file_mutation(&canon_clean, true);
        let res = if is_link {
            // Never recurse through a symlink/junction target; remove only the link itself.
            fs::remove_file(&clean).or_else(|_| fs::remove_dir(&clean))
        } else if meta.is_dir() {
            if recursive {
                fs::remove_dir_all(&clean)
            } else if remove_empty_dirs {
                fs::remove_dir(&clean)
            } else {
                err.push_str(&format!("rm: {raw}: is a directory\n"));
                code = 1;
                continue;
            }
        } else {
            fs::remove_file(&clean)
        };
        if let Err(e) = res {
            if recursive {
                workspace_cache::global().invalidate_file_mutation(&canon_clean, true);
            }
            err.push_str(&format!("rm: {raw}: {e}\n"));
            code = 1;
        } else {
            workspace_cache::global().invalidate_file_mutation(&canon_clean, true);
        }
    }
    (code, String::new(), err)
}

impl ShellCommand for GuardedRmCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        exec_blocking_fs_mut(context, &self.ctx, run_rm_sync)
    }
}

pub(super) const CP_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("recursive", Some('r'), Some("recursive")),
    FlagSpec::flag("recursive", Some('R'), None),
    FlagSpec::flag("archive", Some('a'), Some("archive")),
    FlagSpec::flag("force", Some('f'), Some("force")),
    FlagSpec::flag("times", Some('p'), None),
    FlagSpec::opt_str("preserve", None, Some("preserve")),
    FlagSpec::flag("links", Some('d'), None),
    FlagSpec::flag("no_follow", Some('P'), Some("no-dereference")),
    FlagSpec::flag("follow", Some('L'), Some("dereference")),
    FlagSpec::flag("no_clobber", Some('n'), Some("no-clobber")),
    FlagSpec::flag("update", Some('u'), Some("update")),
    FlagSpec::flag("verbose", Some('v'), Some("verbose")),
    FlagSpec::str("target", Some('t'), Some("target-directory")),
    FlagSpec::flag("exact_target", Some('T'), Some("no-target-directory")),
];

/// Sets times of a file or folder, a read-only one too.
pub(crate) fn set_file_times(path: &Path, times: fs::FileTimes) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES};

    fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?
        .set_times(times)
}

fn clear_readonly(path: &Path, mut perms: fs::Permissions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(perms.mode() | 0o200);
        let _ = fs::set_permissions(path, perms);
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
}

pub(super) struct GuardedCpCommand {
    pub ctx: ExecCtx,
}

pub(super) fn run_cp_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("cp", CP_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
    };
    let recursive = parsed.has("recursive") || parsed.has("archive");
    // Without a value it means mode, ownership and times. With an empty one GNU refuses it.
    let bare = args.iter().filter(|arg| *arg == "--preserve").count();
    let values = parsed.strs("preserve");
    if values.iter().filter(|value| value.is_empty()).count() > bare {
        return (1, String::new(), "cp: ambiguous argument '' for '--preserve'\n".to_string());
    }
    let kept = match preserved_attributes(&values) {
        Ok(kept) => kept,
        Err(msg) => return (1, String::new(), msg),
    };
    let mut copier = Copier {
        root: ctx.root.as_deref(),
        recursive,
        keep_times: parsed.has("archive") || parsed.has("times") || kept.0,
        keep_links: parsed.has("archive") || parsed.has("links") || kept.1,
        follow: match parsed.last_of(&["follow", "no_follow", "links", "archive"]) {
            Some(last) => last == "follow",
            None => !recursive,
        },
        no_clobber: parsed.has("no_clobber"),
        update: parsed.has("update"),
        force: parsed.has("force"),
        verbose: parsed.has("verbose"),
        ..Copier::default()
    };
    let exact_target = parsed.has("exact_target");
    let (paths, dst_raw) = match sources_and_target("cp", parsed, |dir| resolve_arg_path(cwd, dir).is_dir()) {
        Ok(operands) => operands,
        Err(msg) => return (1, String::new(), msg),
    };
    if dst_raw.is_empty() {
        return (
            1,
            String::new(),
            "cp: cannot stat '': No such file or directory\n".to_string(),
        );
    }
    let wants_dir = raw_implies_dir_target(&dst_raw);
    let dst = match resolve_safe_write_target(
        &dst_raw,
        cwd,
        ctx.root.as_deref(),
        DirTargetPolicy::IntoDir,
        NullDevicePolicy::AllowSink,
    ) {
        Ok(ResolvedWriteTarget::File(p)) => p,
        Ok(ResolvedWriteTarget::NullSink) => return run_cp_to_null_sink(&paths, cwd, ctx),
        Ok(ResolvedWriteTarget::Stdout | ResolvedWriteTarget::Stderr) => {
            return (
                1,
                String::new(),
                format!("cp: copying to '{dst_raw}' is not supported; use `cat` instead\n"),
            );
        }
        Err(msg) if msg.starts_with("[blocked by --root") => {
            return (1, String::new(), format!("{msg}\n"))
        }
        Err(msg) => return (1, String::new(), format!("cp: {msg}\n")),
    };
    if let Err(e) = validate_safe_write_path_components(&dst, false) {
        return (1, String::new(), format!("cp: {dst_raw}: {e}\n"));
    }
    if paths.len() > 1 && !dst.is_dir() {
        return (1, String::new(), format!("cp: target '{dst_raw}' is not a directory\n"));
    }
    let mut code = 0;
    let mut err = String::new();
    for src_raw in &paths {
        let mut fail = |msg: String| {
            err.push_str(&msg);
            code = 1;
        };
        if src_raw.is_empty() {
            fail("cp: cannot stat '': No such file or directory\n".to_string());
            continue;
        }
        // `None` is `/dev/null`: an empty file that goes through the same checks as any other.
        let src = if is_null_device(src_raw) {
            None
        } else {
            match ctx.resolve_path(cwd, src_raw, PathAccess::Read) {
                Ok(p) => Some(p),
                Err(msg) => {
                    fail(format!("{msg}\n"));
                    continue;
                }
            }
        };
        let src_meta = match src.as_deref().map(fs::metadata).transpose() {
            Ok(meta) => meta,
            Err(e) => {
                fail(format!("cp: {src_raw}: {e}\n"));
                continue;
            }
        };
        let src_is_dir = src_meta.is_some_and(|m| m.is_dir());
        let src_is_link = |src: &PathBuf| fs::symlink_metadata(src).is_ok_and(|m| is_reparse_or_symlink(&m));
        let src_is_link = src.as_ref().is_some_and(src_is_link);
        if wants_dir && !dst.is_dir() {
            let dst_entry_exists = fs::symlink_metadata(&dst).is_ok();
            if dst_entry_exists || !src_is_dir || src_is_link {
                fail(format!("cp: cannot create regular file '{dst_raw}': Not a directory\n"));
                continue;
            }
        }
        // `cp -r src/. dst` copies what is in `src` into `dst` itself.
        let into = dst.is_dir()
            && !exact_target
            && (src.is_none() || trailing_dot_component(src_raw).is_none());
        let name = src.as_deref().map_or(Some(OsStr::new("null")), Path::file_name);
        let target_cand = match name {
            Some(n) if into => dst.join(n),
            _ => dst.clone(),
        };
        let target = match ctx.root {
            Some(ref r) => match check_path_within_clean_root(r, &target_cand, PathAccess::Write) {
                Ok(p) => p,
                Err(msg) => {
                    fail(format!("{msg}\n"));
                    continue;
                }
            },
            None => target_cand,
        };
        if let Err(e) = validate_safe_write_path_components(&target, false) {
            fail(format!("cp: {src_raw}: {e}\n"));
            continue;
        }
        let shown = (src_raw.clone(), shown_target(&dst_raw, src_raw, into));
        let res = match src.as_deref().filter(|_| src_is_dir) {
            None => copier.file(src.as_deref(), &target, &shown),
            Some(_) if !recursive => Err(io::Error::other("omitting directory (pass -r)")),
            Some(src) => {
                let real = canonicalize_clean(src).unwrap_or_else(|_| normalize_lexical_components(src));
                let real_target =
                    canonicalize_clean(&target).unwrap_or_else(|_| normalize_lexical_components(&target));
                let is_link_itself = src_is_link && !raw_implies_dir_target(src_raw);
                if paths_equal_ci(&real, &real_target) {
                    Err(same_file_error(&shown))
                } else if path_starts_with_ci(&real_target, &real) {
                    Err(io::Error::other("cannot copy a directory into itself"))
                } else if target.parent().is_some_and(|p| !p.exists()) {
                    Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("cannot create directory '{}': No such file or directory", shown.1),
                    ))
                } else if is_link_itself {
                    copier.entry(src, &target, &shown)
                } else {
                    copier.dir(src, &target, &shown)
                }
            }
        };
        if recursive || !src_is_dir {
            workspace_cache::global().invalidate_file_mutation(&target, true);
        }
        match res {
            // `cp a/x b/x dir`: the second file must not silently replace the first one.
            Ok(()) if !src_is_dir => {
                if copier.wrote {
                    copier.created.insert(target_key(&target), src);
                }
            }
            Ok(()) => {}
            Err(e) => fail(format!("cp: {src_raw}: {e}\n")),
        }
    }
    err.push_str(&copier.err);
    (code | i32::from(!copier.err.is_empty()), copier.out, err)
}

/// The operands of `cp` and `mv`, with the target from the end of the list or from `-t`.
fn sources_and_target(
    name: &str,
    parsed: crate::args::ParsedArgs,
    is_dir: impl Fn(&str) -> bool,
) -> Result<(Vec<String>, String), String> {
    let exact = parsed.has("exact_target");
    if parsed.strs("target").len() > 1 {
        return Err(format!("{name}: multiple target directories specified\n"));
    }
    let dir = parsed.last_str("target").map(str::to_string);
    let mut paths = parsed.into_positionals();
    let target = match &dir {
        Some(dir) => Some(dir.clone()),
        None => paths.pop(),
    };
    let Some(target) = target.filter(|_| !paths.is_empty()) else {
        return Err(format!("{name}: missing file operand\n"));
    };
    if exact && dir.is_some() {
        return Err(format!("{name}: cannot combine -t and -T\n"));
    }
    if exact && paths.len() > 1 {
        return Err(format!("{name}: extra operand '{target}'\n"));
    }
    if dir.is_some() && !is_dir(&target) {
        return Err(format!("{name}: target '{target}' is not a directory\n"));
    }
    Ok((paths, target))
}

/// How `-v` shows the copy of `src` in `dst`.
fn shown_target(dst: &str, src: &str, into: bool) -> String {
    let name = src.trim_end_matches('/').rsplit('/').next();
    match name {
        Some(name) if into => format!("{}/{name}", dst.trim_end_matches('/')),
        _ => dst.to_string(),
    }
}

/// Which of times and hard links the values of `--preserve` keep.
fn preserved_attributes(values: &[&str]) -> Result<(bool, bool), String> {
    let known = ["mode", "timestamps", "ownership", "links", "all"];
    let (mut times, mut links) = (false, false);
    for name in values.iter().filter(|value| !value.is_empty()).flat_map(|value| value.split(',')) {
        // GNU accepts a name that is cut short.
        match known.iter().find(|known| !name.is_empty() && known.starts_with(name)) {
            Some(&"timestamps") => times = true,
            Some(&"links") => links = true,
            Some(&"all") => (times, links) = (true, true),
            Some(_) => {}
            None => return Err(format!("cp: invalid argument '{name}' for '--preserve'\n")),
        }
    }
    Ok((times || values.iter().any(|value| value.is_empty()), links))
}

/// A file's identity, the same under each of its names, and how many names it has.
fn file_id(path: &Path) -> Option<((u32, u64), u32)> {
    let details = stat_details(path).ok()?;
    Some(((details.device, details.inode), details.links))
}

fn is_same_file(a: &Path, b: &Path) -> bool {
    file_id(a).is_some_and(|a| file_id(b).is_some_and(|b| a.0 == b.0))
}

fn same_file_error((src, target): &(String, String)) -> io::Error {
    io::Error::other(format!("'{src}' and '{target}' are the same file"))
}

fn is_newer(src: Option<&Path>, old: &fs::Metadata) -> bool {
    let newer = || Some(fs::metadata(src?).ok()?.modified().ok()? > old.modified().ok()?);
    newer().unwrap_or(false)
}

fn target_key(target: &Path) -> String {
    target.to_string_lossy().to_lowercase()
}

/// Copies files and folders with the options of `cp`.
#[derive(Default)]
struct Copier<'a> {
    root: Option<&'a Path>,
    recursive: bool,
    /// Keep the time of the last change. Windows keeps the attributes in any case.
    keep_times: bool,
    /// Copies of one file under two names are one file again.
    keep_links: bool,
    /// Take a link for what it points to.
    follow: bool,
    no_clobber: bool,
    update: bool,
    force: bool,
    verbose: bool,
    out: String,
    err: String,
    /// Folders being copied, by their real path: a link to one of them would never end.
    open: Vec<PathBuf>,
    /// Files that were named as a source, by their target.
    created: HashMap<String, Option<PathBuf>>,
    /// With `keep_links`, the first copy of each file that has several names.
    linked: HashMap<(u32, u64), PathBuf>,
    /// Whether the last call of `file` wrote anything.
    wrote: bool,
}

impl Copier<'_> {
    fn check(&self, path: &Path, access: PathAccess) -> io::Result<()> {
        match self.root.map(|root| check_path_within_clean_root(root, path, access)) {
            Some(Err(msg)) => Err(io::Error::new(io::ErrorKind::PermissionDenied, msg)),
            _ => Ok(()),
        }
    }

    /// Refuses to write through a link at the destination.
    fn check_target(&self, target: &Path) -> io::Result<Option<fs::Metadata>> {
        let meta = fs::symlink_metadata(target).ok();
        if !meta.as_ref().is_some_and(is_reparse_or_symlink) {
            return Ok(meta);
        }
        self.check(target, PathAccess::Write)
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, blocked_root_err()))?;
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to write through destination symlink/junction",
        ))
    }

    /// Whether `target` may be written, in the order in which GNU `cp` asks. Every file that is
    /// copied passes here.
    fn may_write(&self, src: Option<&Path>, target: &Path, shown: &(String, String)) -> io::Result<bool> {
        let Some(old) = self.check_target(target)? else {
            return Ok(true);
        };
        if old.is_dir() {
            return Err(io::Error::other(format!(
                "cannot overwrite directory '{}' with non-directory",
                shown.1
            )));
        }
        if self.no_clobber {
            return Ok(false);
        }
        if src.is_some_and(|src| is_same_file(src, target)) {
            return Err(same_file_error(shown));
        }
        if self.update && !is_newer(src, &old) {
            return Ok(false);
        }
        let real = |path: Option<&Path>| canonicalize_clean(path?).ok();
        match self.created.get(&target_key(target)) {
            None => Ok(true),
            Some(before) if real(before.as_deref()) == real(src) => Ok(false),
            Some(_) => Err(io::Error::other(format!("will not overwrite just-created '{}'", shown.1))),
        }
    }

    /// Copies one file, or makes an empty one for `/dev/null`.
    fn file(&mut self, src: Option<&Path>, target: &Path, shown: &(String, String)) -> io::Result<()> {
        self.wrote = self.may_write(src, target, shown)?;
        let is_link = |src| fs::symlink_metadata(src).is_ok_and(|m| is_reparse_or_symlink(&m));
        let id = src.and_then(file_id).filter(|(_, names)| self.keep_links && *names > 1).map(|(id, _)| id);
        if !self.wrote {
            // The target is new enough, and the other names of the source become names of it.
            if let Some(id) = id.filter(|_| self.update && !self.no_clobber) {
                self.linked.entry(id).or_insert_with(|| target.to_path_buf());
            }
            return Ok(());
        }
        // With -r GNU makes the device itself, which never replaces a file.
        if src.is_none() && self.recursive && self.follow && target.exists() {
            return Err(io::Error::other(format!("cannot create special file '{}': File exists", shown.1)));
        }
        let first = id.and_then(|id| self.linked.get(&id).cloned());
        // GNU replaces the target instead of writing into it when links are kept, and for a source
        // that is no regular file. A second name of the target, such as a backup, keeps its content.
        if self.keep_links || !self.follow && src.is_none_or(is_link) {
            let has_backup = file_id(target).is_some_and(|(_, names)| names > 1);
            if has_backup || first.is_some() && target.exists() {
                src.map(File::open).transpose()?;
                fs::remove_file(target)?;
            }
        }
        if !first.is_some_and(|first| fs::hard_link(first, target).is_ok()) {
            copy_file_with_force(src, target, self.force)?;
            if src.is_some() && !self.keep_times {
                // Windows gives a copy the time of the original, and `make` would not see it.
                let _ = set_file_times(target, fs::FileTimes::new().set_modified(SystemTime::now()));
            }
        }
        if let Some(id) = id {
            self.linked.insert(id, target.to_path_buf());
        }
        self.show(shown);
        Ok(())
    }

    fn show(&mut self, (src, target): &(String, String)) {
        if self.verbose {
            self.out.push_str(&format!("'{src}' -> '{target}'\n"));
        }
    }

    /// Copies a folder. What fails inside it is reported, and the rest is still copied.
    fn dir(&mut self, src: &Path, target: &Path, shown: &(String, String)) -> io::Result<()> {
        self.check(src, PathAccess::Read)?;
        self.check(target, PathAccess::Write)?;
        self.check_target(target)?;
        if !target.is_dir() {
            fs::create_dir(target)?;
            self.show(shown);
        }
        self.open.push(canonicalize_clean(src)?);
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let name = entry.file_name();
            let text = name.to_string_lossy();
            let shown = (
                format!("{}/{text}", shown.0.trim_end_matches('/')),
                format!("{}/{text}", shown.1.trim_end_matches('/')),
            );
            if let Err(e) = self.entry(&entry.path(), &target.join(&name), &shown) {
                self.err.push_str(&format!("cp: {}: {e}\n", shown.0));
            }
        }
        self.open.pop();
        Ok(())
    }

    fn entry(&mut self, src: &Path, target: &Path, shown: &(String, String)) -> io::Result<()> {
        let is_link = is_reparse_or_symlink(&fs::symlink_metadata(src)?);
        if is_link {
            // A link is copied as what it points to, as Git Bash does.
            let real = canonicalize_clean(src)?;
            if self.check(&real, PathAccess::Read).is_err() {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, blocked_root_err()));
            }
            if self.open.iter().any(|dir| path_starts_with_ci(dir, &real)) {
                return Err(io::Error::other("not copied, the link leads back to its own folder"));
            }
        }
        self.check(src, PathAccess::Read)?;
        self.check(target, PathAccess::Write)?;
        if !fs::metadata(src)?.is_dir() {
            return self.file(Some(src), target, shown);
        }
        let old = fs::symlink_metadata(target).ok().filter(|_| is_link && !self.follow);
        if let Some(old) = old {
            if self.no_clobber || self.update && !is_newer(Some(src), &old) {
                return Ok(());
            }
            return Err(io::Error::other(format!("cannot replace '{}' with a link", shown.1)));
        }
        self.dir(src, target, shown)
    }
}

/// `cp src... /dev/null`: every source is still resolved (`--root` read fence included)
/// and read to the end, so a missing, forbidden, or unreadable source fails like GNU cp;
/// the bytes are discarded. Directories cannot be copied onto the null device.
fn run_cp_to_null_sink(paths: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let mut code = 0;
    let mut err = String::new();
    for src_raw in paths {
        if src_raw.is_empty() {
            err.push_str("cp: cannot stat '': No such file or directory\n");
            code = 1;
            continue;
        }
        if is_null_device(src_raw) {
            continue;
        }
        let src = match ctx.resolve_path(cwd, src_raw, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        let res = match fs::metadata(&src) {
            Ok(m) if m.is_dir() => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot overwrite non-directory '/dev/null' with a directory",
            )),
            Ok(_) => {
                File::open(&src).and_then(|mut f| io::copy(&mut f, &mut io::sink()).map(|_| ()))
            }
            Err(e) => Err(e),
        };
        if let Err(e) = res {
            err.push_str(&format!("cp: {src_raw}: {e}\n"));
            code = 1;
        }
    }
    (code, String::new(), err)
}

/// Writes a copy of `src`, or an empty file for `None`. With `force`, a target that refuses to be
/// written is removed first, so a second name of it keeps its content.
fn copy_file_with_force(src: Option<&Path>, target: &Path, force: bool) -> io::Result<()> {
    let write = || match src {
        Some(src) => fs::copy(src, target).map(|_| ()),
        None => File::create(target).map(|_| ()),
    };
    match write() {
        Err(e) if force && e.kind() == io::ErrorKind::PermissionDenied => {
            let old = fs::symlink_metadata(target).ok();
            let Some(old) = old.filter(|m| !m.is_dir() && !is_reparse_or_symlink(m)) else {
                return Err(e);
            };
            src.map(File::open).transpose()?;
            if old.permissions().readonly() {
                clear_readonly(target, old.permissions());
            }
            let _ = fs::remove_file(target);
            write()
        }
        written => written,
    }
}

impl ShellCommand for GuardedCpCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        exec_blocking_fs_mut(context, &self.ctx, run_cp_sync)
    }
}

pub(super) const MV_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("force", Some('f'), Some("force")),
    FlagSpec::flag("no_clobber", Some('n'), Some("no-clobber")),
    FlagSpec::flag("update", Some('u'), Some("update")),
    FlagSpec::flag("verbose", Some('v'), Some("verbose")),
    FlagSpec::str("target", Some('t'), Some("target-directory")),
    FlagSpec::flag("exact_target", Some('T'), Some("no-target-directory")),
];

/// Let the filesystem enforce -n. Checking first and then calling fs::rename
/// would overwrite a file another process created after the check.
fn rename_no_replace(src: &Path, dst: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

    let wide = |p: &Path| -> io::Result<Vec<u16>> {
        let mut buf: Vec<u16> = p.as_os_str().encode_wide().collect();
        if buf.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        buf.push(0);
        Ok(buf)
    };
    let (src, dst) = (wide(src)?, wide(dst)?);
    // SAFETY: both buffers are NUL terminated and live for the call. Zero
    // flags disallow replacement and a non-atomic cross-volume copy.
    if unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

const ERROR_NOT_SAME_DEVICE: i32 = 17;

/// The whole file arrives under a name of its own first, so a full drive or a lost connection
/// leaves the old target as it was, and a second name of the target keeps its content.
fn move_file_across_drives(src: &Path, target: &Path, force: bool, no_clobber: bool) -> io::Result<()> {
    let temp = target.with_file_name(format!(".fastsh-mv-{}", std::process::id()));
    if fs::symlink_metadata(&temp).is_ok() {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("'{}' is in the way", temp.display())));
    }
    let arrive = || match no_clobber {
        true => rename_no_replace(&temp, target),
        false => fs::rename(&temp, target),
    };
    let arrived = fs::copy(src, &temp).and_then(|_| arrive()).or_else(|e| {
        let old = fs::symlink_metadata(target).ok().filter(|m| m.is_file() && m.permissions().readonly());
        match old {
            Some(old) if force && !no_clobber && temp.exists() => {
                clear_readonly(target, old.permissions());
                arrive()
            }
            _ => Err(e),
        }
    });
    if let Err(e) = arrived {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    fs::remove_file(src)
}

pub(super) struct GuardedMvCommand {
    pub ctx: ExecCtx,
}

pub(super) fn run_mv_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("mv", MV_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
    };
    let mode = parsed.last_of(&["force", "no_clobber"]);
    let force = mode == Some("force");
    let no_clobber = mode == Some("no_clobber");
    let update = parsed.has("update");
    let verbose = parsed.has("verbose");
    let exact_target = parsed.has("exact_target");
    let mut out = String::new();
    let (paths, dst_raw) = match sources_and_target("mv", parsed, |dir| resolve_arg_path(cwd, dir).is_dir()) {
        Ok(operands) => operands,
        Err(msg) => return (1, String::new(), msg),
    };
    if dst_raw.is_empty() {
        return (
            1,
            String::new(),
            "mv: cannot stat '': No such file or directory\n".to_string(),
        );
    }
    let wants_dir = raw_implies_dir_target(&dst_raw);
    // `mv src /dev/null` would delete `src`: refused explicitly (rc=1, source untouched).
    let dst = match resolve_safe_write_target(
        &dst_raw,
        cwd,
        ctx.root.as_deref(),
        DirTargetPolicy::IntoDir,
        NullDevicePolicy::RefuseDestructive,
    ) {
        Ok(ResolvedWriteTarget::File(p)) => p,
        Ok(_) => {
            return (
                1,
                String::new(),
                format!("mv: refusing to move onto the stream device '{dst_raw}'\n"),
            );
        }
        Err(msg) if msg.starts_with("[blocked by --root") => {
            return (1, String::new(), format!("{msg}\n"))
        }
        Err(msg) => return (1, String::new(), format!("mv: {msg}\n")),
    };
    if let Err(e) = validate_safe_write_path_components(&dst, false) {
        return (1, String::new(), format!("mv: {dst_raw}: {e}\n"));
    }
    if paths.len() > 1 && !dst.is_dir() {
        return (1, String::new(), format!("mv: target '{dst_raw}' is not a directory\n"));
    }
    let mut created = HashMap::new();
    let mut code = 0;
    let mut err = String::new();
    for src_raw in &paths {
        if src_raw.is_empty() {
            err.push_str("mv: cannot stat '': No such file or directory\n");
            code = 1;
            continue;
        }
        if trailing_dot_component(src_raw).is_some() {
            err.push_str(&format!(
                "mv: refusing to move '.' or '..' directory: skipping '{src_raw}'\n"
            ));
            code = 1;
            continue;
        }
        if is_null_device(src_raw) {
            err.push_str(&format!(
                "mv: refusing to move the null device '{src_raw}'\n"
            ));
            code = 1;
            continue;
        }
        let src = match ctx.resolve_path(cwd, src_raw, PathAccess::Unlink) {
            Ok(p) => p,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        if src.parent().is_none() {
            err.push_str(&format!("mv: refusing to move root directory '{src_raw}'\n"));
            code = 1;
            continue;
        }
        if let Some(ref root_dir) = ctx.root {
            if paths_equal_ci(root_dir, &src) {
                err.push_str(&format!(
                    "[blocked by --root: cannot move root directory '{src_raw}' (root: '{}')]\n",
                    root_dir.display()
                ));
                code = 1;
                continue;
            }
        }
        let src_meta = fs::symlink_metadata(&src);
        let src_is_sym = src_meta
            .as_ref()
            .map(is_reparse_or_symlink)
            .unwrap_or(false);
        let dst_entry_exists = fs::symlink_metadata(&dst).is_ok();
        if wants_dir && !dst.is_dir() && src_meta.is_ok() {
            let src_is_real_dir =
                src_meta.as_ref().is_ok_and(|m| m.is_dir()) && !src_is_sym;
            if dst_entry_exists || !src_is_real_dir {
                err.push_str(&format!(
                    "mv: cannot move '{src_raw}' to '{dst_raw}': Not a directory\n"
                ));
                code = 1;
                continue;
            }
        }
        // `mv docs Docs` finds the folder itself at the target: it gets the new name.
        let is_itself = src.file_name() != dst.file_name() && paths_equal_ci(&src, &dst);
        let into = dst.is_dir() && !exact_target && !is_itself;
        let target_cand = match src.file_name() {
            Some(n) if into => dst.join(n),
            _ => dst.clone(),
        };
        let target = match ctx.root {
            Some(ref r) => match check_path_within_clean_root(r, &target_cand, PathAccess::Write) {
                Ok(p) => p,
                Err(msg) => {
                    err.push_str(&format!("{msg}\n"));
                    code = 1;
                    continue;
                }
            },
            None => target_cand,
        };
        if let Err(e) = validate_safe_write_path_components(&target, false) {
            err.push_str(&format!("mv: {src_raw}: {e}\n"));
            code = 1;
            continue;
        }
        let shown = shown_target(&dst_raw, src_raw, into);
        let src_is_dir = src.is_dir() && !src_is_sym;
        let canon_src = if src_is_sym {
            src.parent()
                .and_then(|p| canonicalize_clean(p).ok())
                .and_then(|cp| src.file_name().map(|n| cp.join(n)))
                .unwrap_or_else(|| normalize_lexical_components(&src))
        } else {
            canonicalize_clean(&src).unwrap_or_else(|_| normalize_lexical_components(&src))
        };
        let canon_target = target
            .parent()
            .and_then(|p| canonicalize_clean(p).ok())
            .and_then(|cp| target.file_name().map(|n| cp.join(n)))
            .unwrap_or_else(|| normalize_lexical_components(&target));
        // `mv file FILE` gives the file another name. There is no second file to protect.
        let is_new_case = src.file_name() != target.file_name() && paths_equal_ci(&canon_src, &canon_target);
        let old = fs::symlink_metadata(&target).ok().filter(|_| !is_new_case);
        if let (Some(old), Ok(new)) = (old, &src_meta) {
            if no_clobber {
                continue;
            }
            let is_newer = || Some(new.modified().ok()? > old.modified().ok()?);
            let is_old = update && !src_is_dir && is_newer() == Some(false);
            let is_same = canonicalize_clean(&src).is_ok_and(|s| canonicalize_clean(&target).is_ok_and(|t| s == t))
                && src.file_name() == target.file_name();
            // Two names of one file: renaming one onto the other would only remove a name.
            let is_hard_link = || {
                let real = |path| canonicalize_clean(path).ok();
                !src_is_sym
                    && !is_reparse_or_symlink(&old)
                    && real(&src).zip(real(&target)).is_some_and(|(a, b)| !paths_equal_ci(&a, &b))
                    && is_same_file(&src, &target)
            };
            let refusal = if is_same || !src_is_dir && is_hard_link() {
                format!("'{src_raw}' and '{shown}' are the same file")
            } else if is_old {
                continue;
            } else if created.contains_key(&target.to_string_lossy().to_lowercase()) {
                format!("will not overwrite just-created '{shown}' with '{src_raw}'")
            } else if src_is_dir && !old.is_dir() {
                format!("cannot overwrite non-directory '{shown}' with directory '{src_raw}'")
            } else if !src_is_dir && old.is_dir() && !is_reparse_or_symlink(&old) {
                format!("cannot overwrite directory '{shown}' with non-directory")
            } else {
                String::new()
            };
            if !refusal.is_empty() {
                err.push_str(&format!("mv: {refusal}\n"));
                code = 1;
                continue;
            }
        }
        if src_is_dir && !is_new_case {
            if let Ok(sc) = canonicalize_clean(&src) {
                let tn =
                    canonicalize_clean(&target).unwrap_or_else(|_| normalize_lexical_components(&target));
                if path_starts_with_ci(&tn, &sc) {
                    err.push_str(&format!(
                        "mv: cannot move '{src_raw}' into a subdirectory of itself\n"
                    ));
                    code = 1;
                    continue;
                }
            }
        }
        if src_is_dir {
            workspace_cache::global().unwatch_root(&canon_src);
        }
        workspace_cache::global().invalidate_file_mutation(&canon_src, true);
        let result = if no_clobber {
            rename_no_replace(&src, &target)
        } else {
            fs::rename(&src, &target)
        };
        let rename_res = match result {
            Err(e)
                if no_clobber && e.kind() == io::ErrorKind::AlreadyExists && src_meta.is_ok() =>
            {
                continue;
            }
            Err(e) if no_clobber && e.raw_os_error() != Some(ERROR_NOT_SAME_DEVICE) => Err(e),
            Ok(()) => Ok(()),
            Err(e) if force && e.kind() == io::ErrorKind::PermissionDenied => {
                if let Ok(tmeta) = fs::symlink_metadata(&target) {
                    if !tmeta.is_dir() && !is_reparse_or_symlink(&tmeta) {
                        let perms = tmeta.permissions();
                        if perms.readonly() {
                            clear_readonly(&target, perms);
                        }
                        let _ = fs::remove_file(&target);
                        fs::rename(&src, &target)
                    } else {
                        Err(e)
                    }
                } else {
                    Err(e)
                }
            }
            Err(e) if e.raw_os_error() == Some(ERROR_NOT_SAME_DEVICE) && !src_is_sym => {
                if src.is_dir() {
                    let mut copier = Copier {
                        root: ctx.root.as_deref(),
                        keep_times: true,
                        keep_links: true,
                        ..Copier::default()
                    };
                    let names = (src_raw.clone(), shown.clone());
                    // Only an empty folder may be replaced, as within one drive.
                    let free = match target.exists() {
                        true => fs::remove_dir(&target),
                        false => Ok(()),
                    };
                    // Nothing is removed unless all of it arrived.
                    match free.and_then(|()| copier.dir(&src, &target, &names)) {
                        Ok(()) if copier.err.is_empty() => fs::remove_dir_all(&src),
                        Ok(()) => Err(io::Error::other(format!(
                            "not everything could be copied, so the original stays\n{}",
                            copier.err.trim_end()
                        ))),
                        Err(e) => Err(e),
                    }
                } else {
                    move_file_across_drives(&src, &target, force, no_clobber)
                }
            }
            Err(e) => Err(e),
        };
        if let Err(e) = rename_res {
            workspace_cache::global().invalidate_file_mutation(&canon_src, true);
            workspace_cache::global().invalidate_file_mutation(&canon_target, true);
            err.push_str(&format!("mv: {src_raw}: {e}\n"));
            code = 1;
        } else {
            workspace_cache::global().invalidate_file_mutation(&canon_src, true);
            workspace_cache::global().invalidate_file_mutation(&canon_target, true);
            created.insert(target.to_string_lossy().to_lowercase(), src.clone());
            if verbose {
                out.push_str(&format!("renamed '{src_raw}' -> '{shown}'\n"));
            }
        }
    }
    (code, out, err)
}

impl ShellCommand for GuardedMvCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        exec_blocking_fs_mut(context, &self.ctx, run_mv_sync)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_copy_never_writes_over_a_folder_that_was_a_junction() {
        let dir = std::env::temp_dir().join(format!("fastsh_cp_junction_{}", std::process::id()));
        for sub in ["a", "other", "d/a/j"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        fs::write(dir.join("other/y"), "NEW").unwrap();
        fs::write(dir.join("d/a/j/y"), "KEEP").unwrap();
        let link = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J", "a\\j", "other"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(link.status.success());
        let ctx = fs_ctx(None);
        for (flags, code, content) in [("-r", 1, "KEEP"), ("-rP", 1, "KEEP"), ("-rn", 0, "KEEP"), ("-rL", 0, "NEW")] {
            let args = [flags, "a", "d"].map(str::to_string);
            assert_eq!(run_cp_sync(&args, &dir, &ctx).0, code, "{flags}");
            assert_eq!(fs::read_to_string(dir.join("d/a/j/y")).unwrap(), content, "{flags}");
        }
        fs::remove_dir(dir.join("a/j")).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_move_between_drives_replaces_the_target_as_a_whole() {
        let dir = std::env::temp_dir().join(format!("fastsh_mv_drives_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let [src, target, backup, nope] = ["src", "target", "backup", "nope"].map(|name| dir.join(name));
        fs::write(&src, "NEW").unwrap();
        fs::write(&target, "OLD").unwrap();
        fs::hard_link(&target, &backup).unwrap();
        assert!(move_file_across_drives(&src, &target, false, true).is_err());
        assert!(move_file_across_drives(&nope, &target, true, false).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "OLD");
        move_file_across_drives(&src, &target, false, false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "NEW");
        assert_eq!(fs::read_to_string(&backup).unwrap(), "OLD");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fastsh_fsops_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fs_ctx(root: Option<PathBuf>) -> ExecCtx {
        ExecCtx {
            stats: Arc::new(ExecStats::default()),
            root,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        }
    }

    fn args(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|x| (*x).to_string()).collect()
    }

    #[tokio::test]
    async fn replay_wc_directory_in_glob() {
        let dir = temp_dir("wcdir");
        fs::create_dir_all(dir.join("q/dir")).unwrap();
        fs::create_dir(dir.join("s")).unwrap();
        fs::write(dir.join("q/g.txt"), "alpha\n").unwrap();
        let cwd = dir.join("s").to_string_lossy().into_owned();
        let r = crate::shell::run_command("wc -l ../q/*", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r.exit_code, 1);
        assert_eq!(r.stderr, "wc: ../q/dir: Is a directory\n");
        assert_eq!(
            r.stdout,
            "      0 ../q/dir\n      1 ../q/g.txt\n      1 total\n"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn replay_mixed_cat_output_preserves_redirect_bytes() {
        let dir = temp_dir("mixed_cat");
        let log = b"\xff\xfeh\0i\0\n\0";
        let tail = b"status\n";
        fs::write(dir.join("log"), log).unwrap();
        fs::write(dir.join("tail"), tail).unwrap();
        let cwd = dir.to_string_lossy();
        let r = crate::shell::run_command("cat log tail > combined", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(
            fs::read(dir.join("combined")).unwrap(),
            [log.as_slice(), tail].concat()
        );
        for cmd in ["cat log tail", "cat log; head -c 900 tail"] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(r.stdout, "hi\nstatus\n", "{cmd}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mv_no_clobber_preserves_collisions_and_obeys_the_last_option() {
        let dir = canonicalize_clean(&temp_dir("mv_no_clobber")).unwrap();
        let ctx = fs_ctx(Some(dir.clone()));
        let move_one = |flags, from, to| run_mv_sync(&args(&[flags, "--", from, to]), &dir, &ctx);
        fs::create_dir(dir.join("out")).unwrap();
        fs::write(dir.join("a b"), b"first").unwrap();
        assert_eq!(
            move_one("-n", "a b", "out"),
            (0, String::new(), String::new())
        );
        assert!(!dir.join("a b").exists());
        fs::write(dir.join("a b"), b"second").unwrap();
        for flag in ["-n", "--no-clobber", "-fn"] {
            assert_eq!(
                move_one(flag, "a b", "out"),
                (0, String::new(), String::new())
            );
            assert_eq!(fs::read(dir.join("a b")).unwrap(), b"second");
            assert_eq!(fs::read(dir.join("out/a b")).unwrap(), b"first");
        }
        assert_ne!(move_one("-n", "absent", "out/a b").0, 0);
        assert_ne!(move_one("-n", "a b", "../escape").0, 0);
        assert_eq!(move_one("-nf", "a b", "out").0, 0);
        assert_eq!(fs::read(dir.join("out/a b")).unwrap(), b"second");
        assert!(!dir.join("a b").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cp_and_mv_null_device_semantics() {
        let dir = temp_dir("nulldev");
        let dir = canonicalize_clean(&dir).unwrap();
        fs::create_dir_all(dir.join("d")).unwrap();
        fs::write(dir.join("src.txt"), "payload").unwrap();
        let ctx = fs_ctx(Some(dir.clone()));

        // cp src /dev/null: reads src, writes nothing, src kept.
        let (rc, _, err) = run_cp_sync(&args(&["src.txt", "/dev/null"]), &dir, &ctx);
        assert_eq!(rc, 0, "{err}");
        assert_eq!(fs::read_to_string(dir.join("src.txt")).unwrap(), "payload");
        let (rc, _, err) = run_cp_sync(&args(&["missing.txt", "/dev/null"]), &dir, &ctx);
        assert_eq!(rc, 1, "missing source must still fail: {err}");

        // cp /dev/null dst: 0-byte file (truncates an existing one).
        fs::write(dir.join("dst.txt"), "old").unwrap();
        let (rc, _, err) = run_cp_sync(&args(&["/dev/null", "dst.txt"]), &dir, &ctx);
        assert_eq!(rc, 0, "{err}");
        assert_eq!(fs::metadata(dir.join("dst.txt")).unwrap().len(), 0);

        // cp f dir/ still copies into the directory.
        let (rc, _, err) = run_cp_sync(&args(&["src.txt", "d/"]), &dir, &ctx);
        assert_eq!(rc, 0, "{err}");
        assert_eq!(
            fs::read_to_string(dir.join("d").join("src.txt")).unwrap(),
            "payload"
        );

        // cp to a stream device is refused, not turned into a file.
        let (rc, _, err) = run_cp_sync(&args(&["src.txt", "/dev/stdout"]), &dir, &ctx);
        assert_eq!(rc, 1, "{err}");
        assert!(!dir.join("dev").exists());

        // mv src /dev/null would destroy src: refused, src kept.
        let (rc, _, err) = run_mv_sync(&args(&["src.txt", "/dev/null"]), &dir, &ctx);
        assert_eq!(rc, 1, "{err}");
        assert!(err.contains("null device"), "{err}");
        assert_eq!(fs::read_to_string(dir.join("src.txt")).unwrap(), "payload");
        let (rc, _, err) = run_mv_sync(&args(&["/dev/null", "x.txt"]), &dir, &ctx);
        assert_eq!(rc, 1, "{err}");
        assert!(!dir.join("x.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmp_ascii_ci_matches_lowercase_copy_compare() {
        let cases = [
            ("abc", "ABD"),
            ("ABC", "abc"),
            ("a", "AB"),
            ("Zeta", "alpha"),
            ("_x", "Ax"),
            ("", "a"),
            ("\u{e9}a", "\u{c9}a"),
        ];
        for (a, b) in cases {
            assert_eq!(
                cmp_ascii_ci(a, b),
                a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()),
                "{a:?} vs {b:?}"
            );
            assert_eq!(
                cmp_ascii_ci(b, a),
                b.to_ascii_lowercase().cmp(&a.to_ascii_lowercase()),
                "{b:?} vs {a:?}"
            );
        }
    }

    #[test]
    fn ls_mtime_uses_gnu_recent_and_old_layouts() {
        let now = 1_800_000_000i64;
        let recent = UNIX_EPOCH + std::time::Duration::from_secs((now - 3_600) as u64);
        let s = format_ls_mtime(recent, now);
        let parts: Vec<&str> = s.split_whitespace().collect();
        assert_eq!(parts.len(), 3, "{s}");
        assert!(MONTH_ABBR.contains(&parts[0]), "{s}");
        assert!(parts[2].contains(':'), "recent mtime shows HH:MM: {s}");

        let old = UNIX_EPOCH + std::time::Duration::from_secs((now - 400 * 86_400) as u64);
        let s_old = format_ls_mtime(old, now);
        let parts_old: Vec<&str> = s_old.split_whitespace().collect();
        assert_eq!(parts_old.len(), 3, "{s_old}");
        assert_eq!(parts_old[2].len(), 4, "old mtime shows year: {s_old}");
        assert!(parts_old[2].chars().all(|c| c.is_ascii_digit()), "{s_old}");

        let future = UNIX_EPOCH + std::time::Duration::from_secs((now + 86_400) as u64);
        assert!(!format_ls_mtime(future, now).contains(':'));
    }

    #[tokio::test]
    async fn negative_head_omits_the_trailing_lines_per_input() {
        let dir = temp_dir("negative_head");
        fs::write(dir.join("a"), "one\n\ntwo").unwrap();
        fs::write(dir.join("b"), "three\nfour\n").unwrap();
        let cwd = dir.to_string_lossy();
        for (cmd, want) in [
            ("head -n -1 a", "one\n\n"),
            ("head --lines=-0 b", "three\nfour\n"),
            ("head -n -4 a", ""),
            ("head -n -3 a", ""),
            ("head -qn -1 a b", "one\n\nthree\n"),
            ("cat a | head -n -2", "one\n"),
            ("head -2 b", "three\nfour\n"),
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(r.stdout, want, "{cmd}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn ls_missing_operand_exits_two_and_lists_remaining_files() {
        let dir = temp_dir("missing_ls");
        fs::write(dir.join("present"), "").unwrap();
        let cwd = dir.to_string_lossy();
        for cmd in ["ls absent", "ls absent present", "ls present absent"] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 2, "{cmd}: {}", r.stderr);
            assert!(r.stderr.contains("absent"));
            assert_eq!(
                r.stdout,
                if cmd.contains("present") {
                    "present\n"
                } else {
                    ""
                }
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn ls_directory_operand_keeps_its_spelling_unless_classified() {
        let dir = temp_dir("ls_operand");
        fs::create_dir_all(dir.join("x/y")).unwrap();
        let cwd = dir.to_string_lossy();
        for (cmd, want) in [
            ("ls -d x/y", "x/y\n"),
            ("ls -d x/y/", "x/y/\n"),
            ("ls -dF x/y", "x/y/\n"),
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(r.stdout, want, "{cmd}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn forced_rm_accepts_unmatched_patterns_only() {
        let dir = temp_dir("rm_unmatched");
        fs::write(dir.join("keep.txt"), "keep").unwrap();
        let cwd = dir.to_string_lossy();
        for cmd in [
            "rm -f *.missing",
            "rm -f '?.missing'",
            "true; rm -f *.missing",
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!((r.exit_code, r.stderr.as_str()), (0, ""), "{cmd}");
        }
        let r = crate::shell::run_command("rm *.missing", Some(&cwd), None)
            .await
            .unwrap();
        assert_ne!(r.exit_code, 0);
        assert_eq!(fs::read(dir.join("keep.txt")).unwrap(), b"keep");
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn ls_long_puts_size_in_gnu_field_five() {
        let dir = temp_dir("ls_long");
        fs::write(dir.join("sized.txt"), "12345").unwrap();
        let cwd_s = dir.to_string_lossy().into_owned();
        let r = crate::shell::run_command("ls -l sized.txt", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        let fields: Vec<&str> = r.stdout.split_whitespace().collect();
        assert_eq!(fields.len(), 9, "GNU 9-column layout: {}", r.stdout);
        assert!(fields[0].starts_with('-'), "{}", r.stdout);
        assert_eq!(fields[1], "1");
        assert_eq!(fields[3], "group");
        assert_eq!(fields[4], "5", "size column: {}", r.stdout);
        assert_eq!(fields[8], "sized.txt");

        let r_awk = crate::shell::run_command("ls -l sized.txt | awk '{print $5}'", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r_awk.stdout.trim(), "5", "{}", r_awk.stderr);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ls_recursive_lists_nested_dirs_under_root() {
        let dir = temp_dir("ls_rec");
        fs::create_dir_all(dir.join("a").join("b")).unwrap();
        fs::write(dir.join("a").join("b").join("leaf.txt"), "x").unwrap();
        let cwd_s = dir.to_string_lossy().into_owned();
        let r = crate::shell::run_command_with_root("ls -R", Some(&cwd_s), None, Some(&dir))
            .await
            .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert!(r.stdout.contains("a/b:"), "{}", r.stdout);
        assert!(r.stdout.contains("leaf.txt"), "{}", r.stdout);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn text_inputs_treat_dev_null_as_empty_file() {
        let dir = temp_dir("devnull_inputs");
        fs::write(dir.join("f.txt"), "b\na\n").unwrap();
        let cwd_s = dir.to_string_lossy().into_owned();
        let r_wc = crate::shell::run_command("wc -l /dev/null", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r_wc.exit_code, 0, "{}", r_wc.stderr);
        assert_eq!(r_wc.stdout.split_whitespace().next(), Some("0"), "{}", r_wc.stdout);
        let r_wc2 = crate::shell::run_command("wc -l f.txt NUL", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r_wc2.exit_code, 0, "{}", r_wc2.stderr);
        assert!(r_wc2.stdout.contains("NUL"), "{}", r_wc2.stdout);
        let r_cat = crate::shell::run_command("cat f.txt /dev/null", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r_cat.exit_code, 0, "{}", r_cat.stderr);
        assert_eq!(r_cat.stdout, "b\na\n");
        for cmd in [
            "sort /dev/null",
            "sort NUL",
            "uniq /dev/null",
            "sed -n p /dev/null",
            "cat /dev/null",
            "cat -n /dev/null",
            "head -n 1 /dev/null",
            "tail -n 1 /dev/null",
        ] {
            let r = crate::shell::run_command(cmd, Some(&cwd_s), None).await.unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert!(r.stdout.is_empty(), "{cmd}: {}", r.stdout);
            assert!(r.stderr.is_empty(), "{cmd}: {}", r.stderr);
        }
        let r = crate::shell::run_command("sort f.txt /dev/null", Some(&cwd_s), None)
            .await
            .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert_eq!(r.stdout, "a\nb\n");
        // Under `--root`, the null device is never joined onto cwd or fenced.
        let r_root = crate::shell::run_command_with_root("sort /dev/null", Some(&cwd_s), None, Some(&dir))
            .await
            .unwrap();
        assert_eq!(r_root.exit_code, 0, "{}", r_root.stderr);
        let _ = fs::remove_dir_all(&dir);
    }
}
