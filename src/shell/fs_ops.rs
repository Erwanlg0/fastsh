use std::collections::{HashSet, VecDeque};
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
use crate::workspace_cache;

use super::fence::{
    blocked_root_err, canonicalize_clean, check_path_within_clean_root, check_path_within_root,
    is_reparse_or_symlink, normalize_lexical_components, path_starts_with_ci, paths_equal_ci,
    raw_implies_dir_target, raw_trailing_dot_or_space_component, resolve_arg_path,
    validate_safe_write_path_components, ExecCtx, PathAccess,
};
use super::ExecStats;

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
            let mut buf = Vec::new();
            if let Err(e) = stdin.clone().pipe_to(&mut buf) {
                let _ = stderr.write_line(&format!("{cmd_name}: {f}: {e}"));
                return Err(2);
            }
            Arc::new(buf)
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
];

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
        classify: parsed.has("classify"),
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
                exit_code = 1;
                continue;
            }
        };
        match fs::metadata(&resolved) {
            Ok(meta) => {
                if opts.dir_only || !meta.is_dir() {
                    files.push((t.clone(), resolved, meta));
                } else {
                    dirs.push((t.clone(), resolved));
                }
            }
            Err(e) => {
                err.push_str(&format!("ls: cannot access '{t}': {e}\n"));
                exit_code = 1;
            }
        }
    }

    if !files.is_empty() {
        sort_ls_entries(&mut files, opts);
        for (name, path, meta) in &files {
            format_ls_entry(&mut out, name, path, meta, opts);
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
        );
    }

    Ok((exit_code, out, err))
}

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
            *exit_code = 1;
            return;
        }
    };

    let mut entries = Vec::new();
    if opts.all && !opts.almost_all {
        if let Ok(m) = fs::metadata(dir_path) {
            entries.push((".".to_string(), dir_path.to_path_buf(), m));
        }
        if let Some(parent) = dir_path.parent() {
            if let Ok(m) = fs::metadata(parent) {
                entries.push(("..".to_string(), parent.to_path_buf(), m));
            }
        }
    }

    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !opts.all && !opts.almost_all && name.starts_with('.') {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            entries.push((name, entry.path(), meta));
        }
    }

    sort_ls_entries(&mut entries, opts);
    let mut subdirs = Vec::new();
    for (name, path, meta) in &entries {
        format_ls_entry(out, name, path, meta, opts);
        if opts.recursive && meta.is_dir() && name != "." && name != ".." {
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
        list_dir_recursive(out, err, exit_code, &sub_disp, &sub_path, opts, true, visited);
    }
}

fn sort_ls_entries(entries: &mut [(String, PathBuf, fs::Metadata)], opts: LsOpts) {
    entries.sort_by(|a, b| {
        let ord = if opts.sort_size {
            b.2.len().cmp(&a.2.len()).then_with(|| a.0.cmp(&b.0))
        } else if opts.sort_time {
            let ta = a.2.modified().unwrap_or(UNIX_EPOCH);
            let tb = b.2.modified().unwrap_or(UNIX_EPOCH);
            tb.cmp(&ta).then_with(|| a.0.cmp(&b.0))
        } else {
            a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase())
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

fn format_ls_entry(out: &mut String, name: &str, path: &Path, meta: &fs::Metadata, opts: LsOpts) {
    let is_sym = (opts.long || opts.classify)
        && fs::symlink_metadata(path)
            .map(|sm| is_reparse_or_symlink(&sm))
            .unwrap_or(false);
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
    } else if meta.is_dir() {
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
        .map(format_system_time)
        .unwrap_or_else(|| "---- -- -- --:--".to_string());
    out.push_str(&format!("{kind}{ro}{ro}{ro} {size_str:>8} {mtime} {name}{suffix}\n"));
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

fn format_system_time(st: SystemTime) -> String {
    let secs = st.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let (y, m, d, hour, min, _) = utc_ymdhms_from_secs(secs);
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{min:02}")
}

// ============================================================================
// Built-in: `cat`
// ============================================================================

pub(super) const CAT_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("number_all", Some('n'), Some("number")),
    FlagSpec::flag("number_nonblank", Some('b'), Some("number-nonblank")),
    FlagSpec::flag("squeeze_blank", Some('s'), Some("squeeze-blank")),
    FlagSpec::flag("compact_nums", None, Some("compact-nums")),
    FlagSpec::usize_range("max_lines", None, Some("max-lines"), 0, usize::MAX),
];

fn cached_cat_bytes(path: &Path) -> Option<std::sync::Arc<Vec<u8>>> {
    let cache = workspace_cache::global();
    cache.get_cached_bytes(path).or_else(|| {
        if cache.is_enabled()
            && fs::metadata(path)
                .is_ok_and(|meta| meta.len() <= workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES as u64)
        {
            cache.read_file_verified(path).ok()
        } else {
            None
        }
    })
}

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
    let compact_nums = parsed.has("compact_nums");
    let max_lines = parsed.last_usize("max_lines");
    let mut files = parsed.into_positionals();
    if files.is_empty() {
        files.push("-".to_string());
    }

    let mut exit_code = 0;
    let mut line_num = 1usize;
    let mut prev_blank = false;
    let mut lines_remaining = max_lines;

    for path_str in files {
        if lines_remaining == Some(0) {
            if path_str != "-" {
                let full = match ctx.resolve_path(cwd, &path_str, PathAccess::Read) {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
                        exit_code = 1;
                        continue;
                    }
                };
                if let Err(e) = File::open(&full) {
                    let _ = stderr.write_line(&format!("cat: {path_str}: {e}"));
                    exit_code = 1;
                }
            }
            continue;
        }
        if !number_all && !number_nonblank && !squeeze_blank && lines_remaining.is_none() {
            if path_str == "-" {
                if let Err(e) = stdin.clone().pipe_to_sender(stdout.clone()) {
                    let _ = stderr.write_line(&format!("cat: {e}"));
                    exit_code = 1;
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
                if let Some(bytes) = cached_cat_bytes(&full) {
                    let _ = stdout.write_all(&bytes);
                } else {
                    match File::open(&full) {
                        Ok(mut f) => {
                            let mut buf = vec![0u8; 64 * 1024];
                            loop {
                                match f.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        if stdout.write_all(&buf[..n]).is_err() {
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
            }
            continue;
        }

        let cached_bytes;
        let reader: Box<dyn BufRead + '_> = if path_str == "-" {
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
            cached_bytes = cached_cat_bytes(&full);
            if let Some(bytes) = &cached_bytes {
                Box::new(BufReader::with_capacity(
                    64 * 1024,
                    std::io::Cursor::new(bytes.as_slice()),
                ))
            } else {
                match File::open(&full) {
                    Ok(f) => Box::new(BufReader::with_capacity(64 * 1024, f)),
                    Err(e) => {
                        let _ = stderr.write_line(&format!("cat: {path_str}: {e}"));
                        exit_code = 1;
                        continue;
                    }
                }
            }
        };

        let mut reader = reader;
        let mut raw_line = Vec::new();
        loop {
            if lines_remaining == Some(0) {
                break;
            }
            raw_line.clear();
            match reader.read_until(b'\n', &mut raw_line) {
                Ok(0) => break,
                Ok(_) => {
                    let is_blank = raw_line == b"\n" || raw_line == b"\r\n";
                    if squeeze_blank && is_blank && prev_blank {
                        continue;
                    }
                    prev_blank = is_blank;
                    if number_nonblank {
                        if is_blank {
                            let _ = stdout.write_all(&raw_line);
                        } else {
                            let number = if compact_nums {
                                format!("{line_num}\t")
                            } else {
                                format!("{line_num:6}\t")
                            };
                            let _ = stdout.write_all(number.as_bytes());
                            let _ = stdout.write_all(&raw_line);
                            line_num += 1;
                        }
                    } else if number_all {
                        let number = if compact_nums {
                            format!("{line_num}\t")
                        } else {
                            format!("{line_num:6}\t")
                        };
                        let _ = stdout.write_all(number.as_bytes());
                        let _ = stdout.write_all(&raw_line);
                        line_num += 1;
                    } else {
                        let _ = stdout.write_all(&raw_line);
                    }
                    if let Some(remaining) = &mut lines_remaining {
                        *remaining -= 1;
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
    FlagSpec::usize_range("bytes", Some('c'), Some("bytes"), 0, usize::MAX),
    FlagSpec::usize_range("max_columns", None, Some("max-cols"), 0, usize::MAX),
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
    FromLine(usize),
    Bytes(usize),
}

pub(super) fn parse_slice_line_count(is_head: bool, v: &str) -> Result<SliceCount, String> {
    if !is_head {
        if let Some(plus) = v.strip_prefix('+') {
            return plus
                .parse::<usize>()
                .map(|n| SliceCount::FromLine(n.max(1)))
                .map_err(|_| format!("invalid line count '{v}'"));
        }
    }
    v.parse::<usize>()
        .map(SliceCount::Lines)
        .map_err(|_| format!("invalid line count '{v}'"))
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
    file_len: u64,
    count: &SliceCount,
    abort_flag: &std::sync::atomic::AtomicBool,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> Option<i32> {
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
        SliceCount::FromLine(_) => None,
    }
}

fn tail_cached_slice<'a>(bytes: &'a [u8], count: &SliceCount) -> &'a [u8] {
    match count {
        SliceCount::Bytes(n) => &bytes[bytes.len().saturating_sub(*n)..],
        SliceCount::Lines(0) => &bytes[bytes.len()..],
        SliceCount::Lines(n) => {
            let end = if bytes.last() == Some(&b'\n') {
                bytes.len() - 1
            } else {
                bytes.len()
            };
            let mut remaining = *n;
            for idx in memchr::memchr_iter(b'\n', &bytes[..end]).rev() {
                remaining -= 1;
                if remaining == 0 {
                    return &bytes[idx + 1..];
                }
            }
            bytes
        }
        SliceCount::FromLine(start_line) => {
            let mut remaining = start_line.saturating_sub(1);
            if remaining == 0 {
                return bytes;
            }
            for idx in memchr::memchr_iter(b'\n', bytes) {
                remaining -= 1;
                if remaining == 0 {
                    return &bytes[idx + 1..];
                }
            }
            &bytes[bytes.len()..]
        }
    }
}

fn write_tail_data(bytes: &[u8], max_columns: Option<usize>, stdout: &mut ShellPipeWriter) {
    let Some(max_columns) = max_columns else {
        let _ = stdout.write_all(bytes);
        return;
    };

    let mut start = 0;
    while start < bytes.len() {
        let end = memchr::memchr(b'\n', &bytes[start..])
            .map_or(bytes.len(), |offset| start + offset + 1);
        let line = &bytes[start..end];
        let (content, ending) = if line.ends_with(b"\r\n") {
            (&line[..line.len() - 2], &line[line.len() - 2..])
        } else if line.ends_with(b"\n") {
            (&line[..line.len() - 1], &line[line.len() - 1..])
        } else {
            (line, &[][..])
        };
        let text = String::from_utf8_lossy(content);
        if text.char_indices().nth(max_columns).is_some() {
            if max_columns > 0 {
                let prefix_end = text
                    .char_indices()
                    .nth(max_columns - 1)
                    .map_or(text.len(), |(idx, _)| idx);
                let _ = stdout.write_all(text[..prefix_end].as_bytes());
                let _ = stdout.write_all("…".as_bytes());
            }
        } else {
            let _ = stdout.write_all(content);
        }
        let _ = stdout.write_all(ending);
        start = end;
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

    let mut count = SliceCount::Lines(10);
    if let Some(num) = parsed.dash_number() {
        match num.parse::<usize>() {
            Ok(n) => count = SliceCount::Lines(n),
            Err(_) => {
                let _ = stderr.write_line(&format!("{cmd_name}: invalid count '-{num}'"));
                return 1;
            }
        }
    }
    for (id, val) in parsed.occurrences() {
        match (id, val) {
            ("lines", ParsedValue::Str(v)) => match parse_slice_line_count(is_head, v) {
                Ok(c) => count = c,
                Err(msg) => {
                    let _ = stderr.write_line(&format!("{cmd_name}: {msg}"));
                    return 1;
                }
            },
            ("bytes", ParsedValue::Usize(n)) => count = SliceCount::Bytes(*n),
            _ => {}
        }
    }

    let quiet = parsed.has("quiet");
    let verbose = parsed.has("verbose");
    let max_columns = parsed.last_usize("max_columns");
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
        let full = if path_str == "-" {
            None
        } else {
            match ctx.resolve_path(cwd, path_str, PathAccess::Read) {
                Ok(p) => Some(p),
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    exit_code = 1;
                    continue;
                }
            }
        };
        if !is_head {
            if let Some(full) = &full {
                if let Some(bytes) = workspace_cache::global().get_cached_bytes(full) {
                    if show_headers {
                        if idx > 0 {
                            let _ = stdout.write_all(b"\n");
                        }
                        let _ = stdout.write_line(&format!("==> {path_str} <=="));
                    }
                    let line_columns = if matches!(&count, SliceCount::Bytes(_)) {
                        None
                    } else {
                        max_columns
                    };
                    write_tail_data(tail_cached_slice(&bytes, &count), line_columns, stdout);
                    continue;
                }
            }
        }

        let mut reader: Box<dyn BufRead> = if let Some(full) = full {
            let mut f = match File::open(&full) {
                Ok(f) => f,
                Err(e) => {
                    let _ = stderr.write_line(&format!("{cmd_name}: {path_str}: {e}"));
                    exit_code = 1;
                    continue;
                }
            };
            let can_seek_tail = !is_head
                && matches!(&count, SliceCount::Lines(_) | SliceCount::Bytes(_))
                && (max_columns.is_none() || matches!(&count, SliceCount::Bytes(_)));
            if can_seek_tail {
                match f.metadata() {
                    Ok(meta) if meta.is_file() => {
                        if show_headers {
                            if idx > 0 {
                                let _ = stdout.write_all(b"\n");
                            }
                            let _ = stdout.write_line(&format!("==> {path_str} <=="));
                            wrote_header = true;
                        }
                        match try_tail_seek_regular_file(
                            &mut f,
                            meta.len(),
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
                    }
                    _ => Box::new(BufReader::with_capacity(64 * 1024, f)),
                }
            } else {
                Box::new(BufReader::with_capacity(64 * 1024, f))
            }
        } else {
            Box::new(BufReader::with_capacity(64 * 1024, PipeReadAdapter(stdin.clone())))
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
                for _ in 0..*n {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    line.clear();
                    match reader.read_until(b'\n', &mut line) {
                        Ok(0) => break,
                        Ok(_) => write_tail_data(&line, max_columns, stdout),
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
            }
            (SliceCount::Bytes(n), true) => {
                let mut remaining = *n;
                let mut buf = [0u8; 8192];
                while remaining > 0 {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    let to_read = remaining.min(buf.len());
                    match reader.read(&mut buf[..to_read]) {
                        Ok(0) => break,
                        Ok(got) => {
                            let _ = stdout.write_all(&buf[..got]);
                            remaining -= got;
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
            }
            (SliceCount::Lines(n), false) => {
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
                            if ring.len() == *n {
                                ring.pop_front();
                            }
                            ring.push_back(line.clone());
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
                for l in ring {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return 124;
                    }
                    write_tail_data(&l, max_columns, stdout);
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
                                write_tail_data(&line, max_columns, stdout);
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
            (SliceCount::FromLine(_), true) => {}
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
        let n = std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4)
            .min(files.len())
            .max(1);
        let mut loaded = Vec::new();
        std::thread::scope(|scope| {
            let mut jobs = Vec::new();
            for c in files.chunks(files.len().div_ceil(n)) {
                jobs.push(scope.spawn(|| {
                    c.iter()
                        .map(|f| -> Result<WcCounts, String> {
                            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                return Err("wc: aborted".to_string());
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
                                Some(&ctx.stats.abort_flag),
                            )
                        })
                        .collect::<Vec<_>>()
                }));
            }
            for job in jobs {
                loaded.extend(job.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
            }
        });
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return 124;
        }
        for (f, res) in files.iter().zip(loaded) {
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

    let multi = rows.len() > 1;
    let only_one_metric = [show_l, show_w, show_c, show_m, show_max]
        .iter()
        .filter(|&&b| b)
        .count()
        == 1;

    for (counts, name) in &rows {
        let line = format_wc_row(
            *counts,
            name.as_deref(),
            show_l,
            show_w,
            show_c,
            show_m,
            show_max,
            only_one_metric && name.is_none(),
        );
        let _ = stdout.write_line(&line);
    }
    if multi {
        let line = format_wc_row(total, Some("total"), show_l, show_w, show_c, show_m, show_max, false);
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
                    } else if b != b'\r' {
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
    if let Some(cached) = workspace_cache::global().get_cached_bytes(full) {
        return count_wc(&cached, need_words, need_chars, need_max, abort_flag)
            .ok_or_else(|| "wc: aborted".to_string());
    }
    let mut file = File::open(full).map_err(|e| format!("wc: {display}: {e}"))?;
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
    compact_single: bool,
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
    if compact_single && vals.len() == 1 {
        return vals[0].to_string();
    }
    let mut out = vals
        .iter()
        .map(|v| format!("{v:>7}"))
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

impl ShellCommand for GuardedCdCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        if args.len() > 1 {
            let _ = context.stderr.write_line("cd: too many arguments");
            return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(1)));
        }
        let cwd = context.state.cwd().clone();
        let mut print_dir = false;
        let target = if args.is_empty() {
            if let Some(ref root) = self.root {
                root.clone()
            } else if let Some(home) = context
                .state
                .get_var(OsStr::new("HOME"))
                .or_else(|| context.state.get_var(OsStr::new("USERPROFILE")))
            {
                PathBuf::from(home)
            } else {
                let _ = context.stderr.write_line("cd: HOME not set");
                return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(1)));
            }
        } else if args[0] == "-" {
            match context.state.get_var(OsStr::new("OLDPWD")) {
                Some(old) if !old.is_empty() => {
                    print_dir = true;
                    PathBuf::from(old)
                }
                _ => {
                    let _ = context.stderr.write_line("cd: OLDPWD not set");
                    return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(1)));
                }
            }
        } else {
            resolve_arg_path(&cwd, &args[0])
        };

        let clean = match self.root {
            Some(ref root) => match check_path_within_root(root, &target) {
                Ok(c) => c,
                Err(msg) => {
                    let _ = context.stderr.write_line(&msg);
                    return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(1)));
                }
            },
            None => canonicalize_clean(&target).unwrap_or_else(|_| normalize_lexical_components(&target)),
        };

        if !clean.is_dir() {
            let _ = context
                .stderr
                .write_line(&format!("cd: {}: Not a directory", target.display()));
            return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(1)));
        }
        if print_dir {
            let _ = context.stdout.write_line(&clean.to_string_lossy());
        }
        Box::pin(futures::future::ready(ExecuteResult::Continue(
            0,
            vec![
                EnvChange::SetEnvVar(OsString::from("OLDPWD"), cwd.into_os_string()),
                EnvChange::Cd(clean),
            ],
            Vec::new(),
        )))
    }
}

const MKDIR_FLAGS: &[FlagSpec] = &[FlagSpec::flag("parents", Some('p'), Some("parents"))];

pub(super) struct GuardedMkdirCommand {
    pub ctx: ExecCtx,
}

pub(super) fn run_mkdir_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("mkdir", MKDIR_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
    };
    let parents = parsed.has("parents");
    let paths = parsed.into_positionals();
    if paths.is_empty() {
        return (1, String::new(), "mkdir: missing operand\n".to_string());
    }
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
                let res = if parents {
                    fs::create_dir_all(&clean)
                } else {
                    fs::create_dir(&clean)
                };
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
    (code, String::new(), err)
}

impl ShellCommand for GuardedMkdirCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let (code, _, err) = run_mkdir_sync(&args, &cwd, &self.ctx);
        if !err.is_empty() {
            let _ = context.stderr.write_all(err.as_bytes());
        }
        Box::pin(futures::future::ready(ExecuteResult::from_exit_code(code)))
    }
}

const RM_FLAGS: &[FlagSpec] = &[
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
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let (code, _, err) = run_rm_sync(&args, &cwd, &self.ctx);
        if !err.is_empty() {
            let _ = context.stderr.write_all(err.as_bytes());
        }
        Box::pin(futures::future::ready(ExecuteResult::from_exit_code(code)))
    }
}

const CP_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("recursive", Some('r'), Some("recursive")),
    FlagSpec::flag("recursive", Some('R'), None),
    FlagSpec::flag("force", Some('f'), Some("force")),
    FlagSpec::flag("preserve", Some('p'), None),
];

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
    let recursive = parsed.has("recursive");
    let force = parsed.has("force");
    let preserve = parsed.has("preserve");
    let mut paths = parsed.into_positionals();
    if paths.len() < 2 {
        return (1, String::new(), "cp: missing file operand\n".to_string());
    }
    let dst_raw = paths.pop().unwrap();
    if dst_raw.is_empty() {
        return (
            1,
            String::new(),
            "cp: cannot stat '': No such file or directory\n".to_string(),
        );
    }
    let wants_dir = raw_implies_dir_target(&dst_raw);
    let dst = match ctx.resolve_path(cwd, &dst_raw, PathAccess::Write) {
        Ok(p) => p,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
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
        if src_raw.is_empty() {
            err.push_str("cp: cannot stat '': No such file or directory\n");
            code = 1;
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
        let src_meta = fs::symlink_metadata(&src);
        let dst_entry_exists = fs::symlink_metadata(&dst).is_ok();
        if wants_dir && !dst.is_dir() && src_meta.is_ok() {
            let src_is_real_dir = src_meta
                .as_ref()
                .is_ok_and(|m| m.is_dir() && !is_reparse_or_symlink(m));
            if dst_entry_exists || !src_is_real_dir {
                err.push_str(&format!(
                    "cp: cannot create regular file '{dst_raw}': Not a directory\n"
                ));
                code = 1;
                continue;
            }
        }
        let target_cand = if dst.is_dir() {
            match src.file_name() {
                Some(n) => dst.join(n),
                None => dst.clone(),
            }
        } else {
            dst.clone()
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
            err.push_str(&format!("cp: {src_raw}: {e}\n"));
            code = 1;
            continue;
        }
        if let (Ok(sc), Ok(tc)) = (canonicalize_clean(&src), canonicalize_clean(&target)) {
            if paths_equal_ci(&sc, &tc) {
                err.push_str(&format!(
                    "cp: '{src_raw}' and '{}' are the same file\n",
                    target.display()
                ));
                code = 1;
                continue;
            }
        }
        if src.is_dir() {
            if let Ok(sc) = canonicalize_clean(&src) {
                let tn =
                    canonicalize_clean(&target).unwrap_or_else(|_| normalize_lexical_components(&target));
                if path_starts_with_ci(&tn, &sc) {
                    err.push_str(&format!("cp: cannot copy directory '{src_raw}' into itself\n"));
                    code = 1;
                    continue;
                }
            }
        }
        let res = if src.is_dir() {
            if recursive {
                copy_dir_recursive(&src, &target, ctx.root.as_deref())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "omitting directory (pass -r)",
                ))
            }
        } else {
            let copy_res = if let Ok(tmeta) = fs::symlink_metadata(&target) {
                if is_reparse_or_symlink(&tmeta) {
                    if let Some(r) = ctx.root.as_deref() {
                        if check_path_within_clean_root(r, &target, PathAccess::Write).is_err() {
                            Err(io::Error::new(io::ErrorKind::PermissionDenied, blocked_root_err()))
                        } else {
                            Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "refusing to write through destination symlink/junction",
                            ))
                        }
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "refusing to write through destination symlink/junction",
                        ))
                    }
                } else {
                    copy_file_with_force(&src, &target, force)
                }
            } else {
                copy_file_with_force(&src, &target, force)
            };
            if copy_res.is_ok() && preserve {
                if let Ok(src_meta) = fs::metadata(&src) {
                    if let Ok(mtime) = src_meta.modified() {
                        if let Ok(tmeta) = fs::metadata(&target) {
                            let tperms = tmeta.permissions();
                            if tperms.readonly() {
                                clear_readonly(&target, tperms);
                            }
                        }
                        if let Ok(f) = fs::File::options().write(true).open(&target) {
                            let _ = f.set_modified(mtime);
                        }
                    }
                    let _ = fs::set_permissions(&target, src_meta.permissions());
                }
            }
            copy_res
        };
        if let Err(e) = res {
            if recursive || !src.is_dir() {
                workspace_cache::global().invalidate_file_mutation(&target, true);
            }
            err.push_str(&format!("cp: {src_raw}: {e}\n"));
            code = 1;
        } else {
            workspace_cache::global().invalidate_file_mutation(&target, true);
        }
    }
    (code, String::new(), err)
}

fn copy_file_with_force(src: &Path, target: &Path, force: bool) -> io::Result<()> {
    match fs::copy(src, target) {
        Ok(_) => Ok(()),
        Err(e) if force && e.kind() == io::ErrorKind::PermissionDenied => {
            if let Ok(tmeta) = fs::symlink_metadata(target) {
                if !tmeta.is_dir() && !is_reparse_or_symlink(&tmeta) {
                    let perms = tmeta.permissions();
                    if perms.readonly() {
                        clear_readonly(target, perms);
                    }
                    let _ = fs::remove_file(target);
                    return fs::copy(src, target).map(|_| ());
                }
            }
            Err(e)
        }
        Err(e) => Err(e),
    }
}

impl ShellCommand for GuardedCpCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let (code, _, err) = run_cp_sync(&args, &cwd, &self.ctx);
        if !err.is_empty() {
            let _ = context.stderr.write_all(err.as_bytes());
        }
        Box::pin(futures::future::ready(ExecuteResult::from_exit_code(code)))
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path, root: Option<&Path>) -> io::Result<()> {
    if let Some(r) = root {
        check_path_within_clean_root(r, src, PathAccess::Read)
            .map_err(|m| io::Error::new(io::ErrorKind::PermissionDenied, m))?;
        check_path_within_clean_root(r, dst, PathAccess::Write)
            .map_err(|m| io::Error::new(io::ErrorKind::PermissionDenied, m))?;
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst) {
        if is_reparse_or_symlink(&dst_meta) {
            if let Some(r) = root {
                if check_path_within_clean_root(r, dst, PathAccess::Write).is_err() {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, blocked_root_err()));
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to write through destination symlink/junction",
            ));
        }
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path)?;
        if is_reparse_or_symlink(&meta) {
            if let Some(r) = root {
                match canonicalize_clean(&entry_path) {
                    Ok(canon) if check_path_within_clean_root(r, &canon, PathAccess::Read).is_ok() => {}
                    _ => {
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, blocked_root_err()));
                    }
                }
            }
            continue;
        }
        let out_path = dst.join(entry.file_name());
        if let Some(r) = root {
            check_path_within_clean_root(r, &entry_path, PathAccess::Read)
                .map_err(|m| io::Error::new(io::ErrorKind::PermissionDenied, m))?;
            check_path_within_clean_root(r, &out_path, PathAccess::Write)
                .map_err(|m| io::Error::new(io::ErrorKind::PermissionDenied, m))?;
        }
        if meta.is_dir() {
            copy_dir_recursive(&entry_path, &out_path, root)?;
        } else {
            if let Ok(out_meta) = fs::symlink_metadata(&out_path) {
                if is_reparse_or_symlink(&out_meta) {
                    if let Some(r) = root {
                        if check_path_within_clean_root(r, &out_path, PathAccess::Write).is_err() {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                blocked_root_err(),
                            ));
                        }
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing to write through destination symlink/junction",
                    ));
                }
            }
            fs::copy(&entry_path, &out_path)?;
        }
    }
    Ok(())
}

const MV_FLAGS: &[FlagSpec] = &[FlagSpec::flag("force", Some('f'), Some("force"))];

pub(super) struct GuardedMvCommand {
    pub ctx: ExecCtx,
}

pub(super) fn run_mv_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("mv", MV_FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
    };
    let force = parsed.has("force");
    let mut paths = parsed.into_positionals();
    if paths.len() < 2 {
        return (1, String::new(), "mv: missing file operand\n".to_string());
    }
    let dst_raw = paths.pop().unwrap();
    if dst_raw.is_empty() {
        return (
            1,
            String::new(),
            "mv: cannot stat '': No such file or directory\n".to_string(),
        );
    }
    let wants_dir = raw_implies_dir_target(&dst_raw);
    let dst = match ctx.resolve_path(cwd, &dst_raw, PathAccess::Write) {
        Ok(p) => p,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
    };
    if let Err(e) = validate_safe_write_path_components(&dst, false) {
        return (1, String::new(), format!("mv: {dst_raw}: {e}\n"));
    }
    if paths.len() > 1 && !dst.is_dir() {
        return (1, String::new(), format!("mv: target '{dst_raw}' is not a directory\n"));
    }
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
        let target_cand = if dst.is_dir() {
            match src.file_name() {
                Some(n) => dst.join(n),
                None => dst.clone(),
            }
        } else {
            dst.clone()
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
        if src.is_dir() && !src_is_sym {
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
        if src.is_dir() && !src_is_sym {
            workspace_cache::global().unwatch_root(&canon_src);
        }
        workspace_cache::global().invalidate_file_mutation(&canon_src, true);
        let rename_res = match fs::rename(&src, &target) {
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
            Err(e) if e.raw_os_error() == Some(17) && !src_is_sym => {
                if src.is_dir() {
                    copy_dir_recursive(&src, &target, ctx.root.as_deref())
                        .and_then(|()| fs::remove_dir_all(&src))
                } else {
                    copy_file_with_force(&src, &target, force).and_then(|_| fs::remove_file(&src))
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
        }
    }
    (code, String::new(), err)
}

impl ShellCommand for GuardedMvCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let (code, _, err) = run_mv_sync(&args, &cwd, &self.ctx);
        if !err.is_empty() {
            let _ = context.stderr.write_all(err.as_bytes());
        }
        Box::pin(futures::future::ready(ExecuteResult::from_exit_code(code)))
    }
}
