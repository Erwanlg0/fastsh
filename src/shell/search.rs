use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Seek as _};
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aho_corasick::AhoCorasick;
use deno_task_shell::{
    ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader, ShellPipeWriter,
};
use futures::future::LocalBoxFuture;
use futures::FutureExt;
use grep_matcher::{Captures, Matcher, NoError};
use grep_regex::RegexMatcherBuilder;
use grep_searcher::{
    BinaryDetection, SearcherBuilder, Sink, SinkContext, SinkContextKind, SinkFinish, SinkMatch,
};
use ignore::overrides::{Override, OverrideBuilder};
use ignore::{WalkBuilder, WalkState};

use crate::args::{ArgType, FlagSpec, ParseOptions, ParsedValue, PosixArgParser};
use crate::encoding::{
    fallback_encoding_from_env_map, file_needs_fallback, for_each_decoded_line,
    for_each_decoded_slice_line, probe_needs_fallback, resolve_encoding_mode, to_grep_encoding,
    EncodingMode, PipeReaderAdapter, FALLBACK_PROBE_BYTES,
};
use crate::trigram_index::{
    extract_file_index, load_disk_index, FileExtract, IndexedFileMeta, TrigramQuery,
    TrigramScratch, WorkspaceTrigramIndex,
};
use crate::workspace_cache::{
    self, CachedFileEntry, SearchReadResult, TreeBuildGuard, TreeLookup,
};

use super::fence::{canonicalize_clean, is_null_device, ExecCtx, PathAccess};
use super::fs_ops::{arg_strings, format_path_display, stdin_is_connected, DisplayPrefix};
use super::ExecStats;

static ACTIVE_WALKS: AtomicUsize = AtomicUsize::new(0);

type CachedByteRecord = (PathBuf, u64, u128, Arc<Vec<u8>>);
type SharedCachedByteRecords = Arc<Mutex<Vec<CachedByteRecord>>>;
type BinaryProbeRecord = (PathBuf, u64, u128);
type SharedBinaryProbeRecords = Arc<Mutex<Vec<BinaryProbeRecord>>>;

struct WalkPermit;
impl WalkPermit {
    fn acquire() -> Self {
        ACTIVE_WALKS.fetch_add(1, Ordering::Relaxed);
        Self
    }
    fn threads(&self) -> usize {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let active = ACTIVE_WALKS.load(Ordering::Relaxed).max(1);
        (cpus / active).clamp(1, 16)
    }
}
impl Drop for WalkPermit {
    fn drop(&mut self) {
        ACTIVE_WALKS.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) fn is_default_noise_dir(name: &str) -> bool {
    matches!(
        name,
        "target" | "node_modules" | "__pycache__" | ".venv" | ".mypy_cache" | ".pytest_cache"
    )
}

/// Checks whether any root or its ancestor directories contain `.git`, `.gitignore`, or `.ignore`.
/// Default noise-directory pruning no longer depends on this (it is applied whenever the
/// standard filters are on), so only tests still call it.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn root_has_gitignore(roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| {
        r.ancestors().any(|anc| {
            anc.join(".gitignore").is_file() || anc.join(".git").exists() || anc.join(".ignore").is_file()
        })
    })
}

/// The ignore files *above* `root` that change what an ignore-aware walk of `root` returns.
///
/// Mirrors the `ignore` crate's parent rules: an ancestor `.ignore` always applies, while the
/// `.gitignore` / `.git/info/exclude` chain stops at the first directory that holds `.git`,
/// counted from `root` itself upward (that directory's own files are still read).
fn ancestor_ignore_files(root: &Path, ctx: Option<&ExecCtx>) -> Option<Vec<(PathBuf, u64)>> {
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
    let mut files = Vec::new();
    let mut git_chain_open = true;
    let mut add = |file: PathBuf| {
        if let Some((size, _)) = file_stamp(&file) {
            files.push((file, size));
        }
    };
    for dir in root.ancestors() {
        if dir != root {
            add(dir.join(".ignore"));
            if git_chain_open {
                add(dir.join(".gitignore"));
            }
        }
        if git_chain_open {
            let git = dir.join(".git");
            if let Some((size, attrs)) = file_stamp(&git) {
                if attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
                    // Linked worktrees store info/exclude in the common Git
                    // directory. Resolve both pointers through the caller's fence.
                    add(worktree_exclude(ctx?, dir, &git, size)?);
                } else if dir != root {
                    add(git.join("info").join("exclude"));
                }
                git_chain_open = false;
            }
        }
    }
    Some(files)
}

fn worktree_exclude(ctx: &ExecCtx, dir: &Path, git: &Path, size: u64) -> Option<PathBuf> {
    let read_pointer = |path: &Path, size: u64| {
        if size > 32 * 1024 {
            return None;
        }
        fs::read_to_string(path).ok()
    };
    let git = ctx
        .resolve_path(dir, git.to_str()?, PathAccess::Read)
        .ok()?;
    let link = read_pointer(&git, size)?;
    let git_dir = Path::new(link.lines().next()?.strip_prefix("gitdir: ")?);
    if !git_dir.is_absolute() {
        return None;
    }
    let pointer = git_dir.join("commondir");
    let pointer = ctx
        .resolve_path(dir, pointer.to_str()?, PathAccess::Read)
        .ok()?;
    let common = read_pointer(&pointer, file_stamp(&pointer)?.0)?;
    let exclude = git_dir.join(common.lines().next()?).join("info/exclude");
    ctx.resolve_path(dir, exclude.to_str()?, PathAccess::Read)
        .ok()
}

type FileStamp = (u64, u32);

/// Reads a file's stamp without opening it: this runs for every ancestor on every search.
fn file_stamp(path: &Path) -> Option<FileStamp> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesExW, GetFileExInfoStandard, WIN32_FILE_ATTRIBUTE_DATA,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: `wide` is NUL-terminated and `data` is the struct this information level fills.
    let ok = unsafe {
        GetFileAttributesExW(
            wide.as_ptr(),
            GetFileExInfoStandard,
            std::ptr::from_mut(&mut data).cast(),
        )
    };
    (ok != 0).then_some((
        (u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow),
        data.dwFileAttributes,
    ))
}

#[cfg(test)]
fn ancestor_ignore_affects_root(root: &Path) -> bool {
    ancestor_ignore_files(root, None).is_none_or(|files| !files.is_empty())
}

/// An editor or checkout can restore the timestamp after an equal-size edit.
/// Hash every applicable outside file, bypassing the cache on unreadable or
/// oversized rules instead of treating their metadata as proof of freshness.
fn ancestor_ignore_signature(root: &Path, ctx: Option<&ExecCtx>) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for (path, size) in ancestor_ignore_files(root, ctx)? {
        if size > 1024 * 1024 {
            return None;
        }
        path.hash(&mut hasher);
        fs::read(path).ok()?.hash(&mut hasher);
    }
    Some(hasher.finish())
}

/// Makes cached ignore-aware trees of `root` safe to reuse by dropping them when the ignore
/// files above `root` changed. `false` means the cache must not be used for this walk.
pub(crate) fn cached_trees_match_outside_ignore_rules(root: &Path) -> bool {
    sync_ignore_rules(root, None)
}

fn sync_ignore_rules(root: &Path, ctx: Option<&ExecCtx>) -> bool {
    let Some(signature) = ancestor_ignore_signature(root, ctx) else {
        return false;
    };
    workspace_cache::global().sync_outside_ignore_rules(root, signature);
    true
}

fn emit_skipped_hint(stats: &ExecStats, skipped: usize, flag_hint: &str) {
    if skipped > 0 {
        stats.meta.lock().hint = Some(format!(
            "{skipped} hidden/ignored skipped (pass {flag_hint} for all)"
        ));
    }
}

fn build_walk(
    roots: &[PathBuf],
    standard_filters: bool,
    hidden: bool,
    no_ignore: bool,
    max_depth: Option<usize>,
    apply_default_noise: bool,
    threads: usize,
) -> WalkBuilder {
    let mut wb = WalkBuilder::new(&roots[0]);
    for r in roots.iter().skip(1) {
        wb.add(r);
    }
    wb.standard_filters(standard_filters)
        .require_git(false)
        .hidden(!hidden)
        .git_ignore(!no_ignore)
        .git_global(!no_ignore)
        .git_exclude(!no_ignore)
        .ignore(!no_ignore)
        .max_depth(max_depth)
        .threads(threads);
    if apply_default_noise {
        let root_set: Vec<PathBuf> = roots.to_vec();
        wb.filter_entry(move |e| {
            if e.depth() > 0 && e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                let name = e.file_name().to_string_lossy();
                if is_default_noise_dir(&name) && !root_set.iter().any(|r| r == e.path()) {
                    return false;
                }
            }
            true
        });
    }
    wb
}

fn type_extensions(ty: &str) -> &'static [&'static str] {
    match ty {
        "rs" | "rust" => &["rs"],
        "py" | "python" => &["py", "pyi", "pyw"],
        "js" | "javascript" => &["js", "mjs", "cjs", "jsx"],
        "ts" | "typescript" => &["ts", "mts", "cts", "tsx"],
        "go" | "golang" => &["go"],
        "java" => &["java"],
        "kt" | "kotlin" => &["kt", "kts"],
        "rb" | "ruby" => &["rb", "rake", "gemspec"],
        "cs" | "csharp" => &["cs", "csx"],
        "php" => &["php", "phtml"],
        "swift" => &["swift"],
        "zig" => &["zig"],
        "scala" => &["scala", "sc"],
        "dart" => &["dart"],
        "elixir" | "ex" => &["ex", "exs"],
        "perl" | "pl" => &["pl", "pm", "t"],
        "luau" | "lua" => &["luau", "lua"],
        "c" => &["c", "h"],
        "cpp" | "cxx" => &["cpp", "cc", "cxx", "hpp", "hh", "hxx", "h"],
        "json" => &["json", "jsonc", "jsonl"],
        "toml" => &["toml"],
        "xml" => &["xml", "xsd", "xsl", "svg"],
        "sql" => &["sql"],
        "proto" | "protobuf" => &["proto"],
        "vue" => &["vue"],
        "svelte" => &["svelte"],
        "tf" | "terraform" => &["tf", "tfvars"],
        "md" | "markdown" => &["md", "mdx", "markdown"],
        "sh" | "shell" | "bash" => &["sh", "bash", "zsh", "ksh"],
        "ps" | "ps1" | "powershell" => &["ps1", "psm1", "psd1"],
        "yaml" | "yml" => &["yaml", "yml"],
        "html" => &["html", "htm"],
        "css" => &["css", "scss", "sass", "less"],
        _ => &[],
    }
}

fn matches_single_type(ext_lower: &str, t: &str) -> bool {
    let exts = type_extensions(t);
    if exts.is_empty() {
        ext_lower == t
    } else {
        exts.contains(&ext_lower)
    }
}

fn matches_types(ext_lower: &str, types: &[String]) -> bool {
    if types.is_empty() {
        return true;
    }
    let mut has_include = false;
    let mut include_matched = false;
    for raw in types {
        if let Some(excluded) = raw.strip_prefix('!') {
            if matches_single_type(ext_lower, excluded) {
                return false;
            }
        } else {
            has_include = true;
            if !include_matched && matches_single_type(ext_lower, raw) {
                include_matched = true;
            }
        }
    }
    !has_include || include_matched
}

/// File-type selection for `-t` / `-T`.
pub(crate) enum FileTypes {
    /// fastsh's extension table: lowercased names, a leading `!` excludes.
    Builtin(Vec<String>),
    /// ripgrep's glob definitions plus the user's `--type-add` ones (matched on the file name,
    /// case-sensitively, as ripgrep does).
    Custom(ignore::types::Types),
}

impl FileTypes {
    /// No type filtering at all.
    pub(crate) fn none() -> Self {
        Self::Builtin(Vec::new())
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::Builtin(names) if names.is_empty())
    }

    fn matches(&self, path: &Path, ext_lower: &str, is_dir: bool) -> bool {
        match self {
            Self::Builtin(names) => matches_types(ext_lower, names),
            Self::Custom(types) => !types.matched(path, is_dir).is_ignore(),
        }
    }
}

/// Builds the `-t` / `-T` filter from the names as typed (a leading `!` marks `-T`).
///
/// Without `--type-add` the fastsh extension table is used unchanged. With it, ripgrep's
/// default definitions plus the user's are compiled, and every selected name additionally
/// keeps the extensions the fastsh table gives it, so adding an unrelated definition never
/// narrows what `-t py` or a bare-extension `-t log` matched before.
fn build_file_types(type_adds: &[&str], selected: &[String]) -> Result<FileTypes, String> {
    if type_adds.is_empty() {
        return Ok(FileTypes::Builtin(
            selected.iter().map(|t| t.to_ascii_lowercase()).collect(),
        ));
    }
    let mut tb = ignore::types::TypesBuilder::new();
    tb.add_defaults();
    for def in type_adds {
        tb.add_def(def)
            .map_err(|e| format!("invalid --type-add '{def}': {e}"))?;
    }
    let defined: HashSet<String> = tb
        .definitions()
        .iter()
        .map(|d| d.name().to_string())
        .collect();
    let mut resolved: Vec<(bool, String)> = Vec::with_capacity(selected.len());
    for raw in selected {
        let (negated, given) = match raw.strip_prefix('!') {
            Some(name) => (true, name),
            None => (false, raw.as_str()),
        };
        // A defined name is used exactly as typed; anything else is a lowercased fastsh name.
        let name = if defined.contains(given) {
            given.to_string()
        } else {
            given.to_ascii_lowercase()
        };
        let unknown = |_| format!("unrecognized file type '{given}'");
        let exts = type_extensions(&name);
        if !exts.is_empty() {
            for ext in exts {
                tb.add(&name, &format!("*.{ext}")).map_err(unknown)?;
            }
        } else if name != "all" && !defined.contains(&name) {
            tb.add(&name, &format!("*.{name}")).map_err(unknown)?;
        }
        resolved.push((negated, name));
    }
    for (negated, name) in &resolved {
        if *negated {
            tb.negate(name);
        } else {
            tb.select(name);
        }
    }
    tb.build()
        .map(FileTypes::Custom)
        .map_err(|e| format!("invalid --type-add: {e}"))
}

/// GNU `grep --include` / `--exclude` rules in command-line order (`true` = `--include`).
/// Each glob is matched against a file's base name; the last rule that matches decides, and a
/// file that no rule matches is searched unless the first rule is an `--include`.
pub(crate) struct NameFilter {
    rules: Vec<(bool, glob::Pattern)>,
}

impl NameFilter {
    fn allows(&self, file_name: &str) -> bool {
        match self
            .rules
            .iter()
            .rev()
            .find(|(_, pat)| pat.matches(file_name))
        {
            Some((include, _)) => *include,
            None => self.rules.first().is_none_or(|(include, _)| !*include),
        }
    }
}

// ============================================================================
// Unified `WorkspaceWalk`
// ============================================================================

// Walks and cache keys use resolved paths. Only the printed name should reflect
// the caller's choice of a parent-relative or absolute starting point.
fn operand_prefix(raw: &str, keep_dot: bool) -> Option<DisplayPrefix> {
    let path = Path::new(raw);
    let prefix = || raw.replace('\\', "/").trim_end_matches('/').to_owned();
    if path.has_root() {
        Some(DisplayPrefix::External(prefix()))
    } else if path
        .components()
        .any(|c| c == std::path::Component::ParentDir)
        || (keep_dot && (raw == "." || raw.starts_with("./") || raw.starts_with(".\\")))
    {
        Some(DisplayPrefix::UnderCwd(prefix()))
    } else {
        None
    }
}

struct OperandPrefixes<'a>(Vec<(&'a Path, DisplayPrefix)>);

impl<'a> OperandPrefixes<'a> {
    fn new(roots: &'a [PathBuf], operands: &[String], keep_dot: bool) -> Self {
        Self(
            roots
                .iter()
                .zip(operands)
                .filter_map(|(root, raw)| {
                    operand_prefix(raw, keep_dot).map(|prefix| (root.as_path(), prefix))
                })
                .collect(),
        )
    }

    fn display(&self, path: &Path, depth: Option<usize>) -> Option<String> {
        // The same file can occur twice when walking overlapping roots, e.g. "." and "..".
        if self.0.is_empty() {
            return None;
        }
        let start = depth.and_then(|d| path.ancestors().nth(d));
        self.0
            .iter()
            .find(|(root, _)| start.is_none_or(|s| s == *root))
            .map(|(root, prefix)| prefix.format_walk_entry(root, path, None).into_owned())
    }
}

pub(crate) struct WalkConfig<'a> {
    pub roots: &'a [PathBuf],
    pub cwd: &'a Path,
    pub standard_filters: bool,
    pub hidden: bool,
    pub no_ignore: bool,
    pub max_depth: Option<usize>,
    pub globs: &'a [String],
    pub types: &'a FileTypes,
    /// GNU `grep --include` / `--exclude` base-name rules; `None` for every other command.
    pub name_filter: Option<&'a NameFilter>,
}

#[derive(Clone, Debug)]
pub(crate) struct WalkedFile {
    multi_root_depth: Option<usize>,
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub watched: bool,
}

pub(crate) struct WalkedEntryRef<'a> {
    multi_root_depth: Option<usize>,
    pub abs_path: &'a Path,
    pub rel_path: std::borrow::Cow<'a, str>,
    pub file_name: &'a str,
    pub ext_lower: &'a str,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
    pub watched: bool,
}

impl WalkedEntryRef<'_> {
    fn to_owned_file(&self) -> WalkedFile {
        WalkedFile {
            multi_root_depth: self.multi_root_depth,
            abs_path: self.abs_path.to_path_buf(),
            rel_path: self.rel_path.as_ref().to_string(),
            watched: self.watched,
        }
    }
}

pub(crate) struct WalkOutcome {
    pub files: Vec<WalkedFile>,
    pub skipped_ignored: usize,
    pub errors: Vec<String>,
    pub aborted: bool,
}

pub(crate) struct VisitOutcome {
    pub(crate) errors: Vec<String>,
    pub(crate) skipped_ignored: usize,
    pub(crate) aborted: bool,
}

pub(crate) struct WorkspaceWalk;

enum ColdEntryIndex {
    NotFile,
    Unindexed,
    Reuse(u32),
    Fresh(FileExtract),
}

fn read_and_extract_for_index(
    path: &Path,
    cache: &workspace_cache::WorkspaceCache,
    dir_meta: &mut workspace_cache::DirMetaCache<'_>,
    scratch: &mut TrigramScratch,
    out: &mut Vec<(usize, FileExtract)>,
    idx_pos: usize,
) -> Option<Arc<Vec<u8>>> {
    let (chgt, fid) = dir_meta.lookup(path);
    if let Some(cached) = cache.probe_raw_watched_bytes(path) {
        if let Ok(f) = fs::File::open(path) {
            if workspace_cache::file_link_count(&f) == 1 {
                if let Ok(m) = f.metadata() {
                    let (sz, mt) = workspace_cache::metadata_sig(&m);
                    let ex = extract_file_index(&cached, sz, mt, chgt, fid, scratch);
                    out.push((idx_pos, ex));
                    return Some(cached);
                }
            } else {
                // Hard link was added after caching: evict stale bytes and mark unindexed so
                // neither this search nor any persisted `.fidx` reuses cached content/metadata.
                cache.evict_cached_file(path);
                out.push((
                    idx_pos,
                    FileExtract {
                        meta: IndexedFileMeta::unindexed(0, 0, 0, 0),
                        trigrams: Vec::new(),
                    },
                ));
                return None;
            }
        }
        out.push((
            idx_pos,
            FileExtract {
                meta: IndexedFileMeta::unindexed(0, 0, 0, 0),
                trigrams: Vec::new(),
            },
        ));
        return Some(cached);
    }
    let Ok(mut f) = fs::File::open(path) else {
        out.push((
            idx_pos,
            FileExtract {
                meta: IndexedFileMeta::unindexed(0, 0, 0, 0),
                trigrams: Vec::new(),
            },
        ));
        return None;
    };
    let Ok(m) = f.metadata() else {
        out.push((
            idx_pos,
            FileExtract {
                meta: IndexedFileMeta::unindexed(0, 0, 0, 0),
                trigrams: Vec::new(),
            },
        ));
        return None;
    };
    let is_reparse = {
        #[cfg(windows)]
        {
            (m.file_attributes() & 0x0400) != 0
        }
        #[cfg(not(windows))]
        {
            false
        }
    };
    let (sz, mt) = workspace_cache::metadata_sig(&m);
    if is_reparse
        || m.file_type().is_symlink()
        || !m.is_file()
        || workspace_cache::file_link_count(&f) > 1
    {
        out.push((
            idx_pos,
            FileExtract {
                meta: IndexedFileMeta::unindexed(sz, mt, 0, 0),
                trigrams: Vec::new(),
            },
        ));
        return None;
    }
    if sz > workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES as u64 {
        out.push((
            idx_pos,
            FileExtract {
                meta: IndexedFileMeta::unindexed(sz, mt, chgt, fid),
                trigrams: Vec::new(),
            },
        ));
        return None;
    }
    let mut bytes = Vec::with_capacity(sz as usize);
    if std::io::Read::take(
        &mut f,
        (workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES + 1) as u64,
    )
    .read_to_end(&mut bytes)
    .is_err()
        || bytes.len() > workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES
    {
        out.push((
            idx_pos,
            FileExtract {
                meta: IndexedFileMeta::unindexed(sz, mt, chgt, fid),
                trigrams: Vec::new(),
            },
        ));
        return None;
    }
    let ex = extract_file_index(&bytes, sz, mt, chgt, fid, scratch);
    out.push((idx_pos, ex));
    Some(Arc::new(bytes))
}

impl WorkspaceWalk {
    pub(crate) fn compile_overrides(base: &Path, globs: &[String]) -> Result<Option<Override>, String> {
        if globs.is_empty() {
            return Ok(None);
        }
        let mut ob = OverrideBuilder::new(base);
        for raw in globs {
            let norm = raw.replace('\\', "/");
            ob.add(&norm)
                .map_err(|e| format!("invalid glob '{raw}': {e}"))?;
        }
        ob.build().map(Some).map_err(|e| format!("invalid glob: {e}"))
    }

    fn override_allows(ov: &Override, abs_path: &Path, is_dir: bool) -> bool {
        if ov.is_empty() {
            return true;
        }
        if ov.matched(abs_path, is_dir).is_ignore() {
            return false;
        }
        if ov.num_ignores() > 0 {
            let base = ov.path();
            let mut cur = abs_path.parent();
            while let Some(p) = cur {
                if !p.starts_with(base) || p == base {
                    break;
                }
                if ov.matched(p, true).is_ignore() {
                    return false;
                }
                cur = p.parent();
            }
        }
        true
    }

    fn count_skipped_root(roots: &[PathBuf], hidden: bool, no_ignore: bool, apply_default_noise: bool) -> usize {
        if hidden || no_ignore || roots.len() != 1 || !roots[0].is_dir() {
            return 0;
        }
        let mut count = 0usize;
        if let Ok(rd) = fs::read_dir(&roots[0]) {
            for ent in rd.flatten() {
                let n = ent.file_name().to_string_lossy().into_owned();
                if n.starts_with('.') || (apply_default_noise && is_default_noise_dir(&n)) {
                    count += 1;
                }
            }
        }
        count
    }

    fn override_base<'a>(roots: &'a [PathBuf], cwd: &'a Path) -> &'a Path {
        if roots.len() == 1 && roots[0].is_dir() {
            &roots[0]
        } else {
            cwd
        }
    }

    /// Unified file/entry collector used by `rg --files`, `fd`, and Phase 2C `outline`.
    pub(crate) fn collect_files(
        cfg: &WalkConfig<'_>,
        ctx: &ExecCtx,
        files_only: bool,
        include_root_dir: bool,
    ) -> Result<WalkOutcome, String> {
        let ov_base = Self::override_base(cfg.roots, cfg.cwd);
        let ov = Self::compile_overrides(ov_base, cfg.globs)?;
        let out_entries: Mutex<Vec<WalkedFile>> = Mutex::new(Vec::new());

        let outcome = Self::visit_entries_parallel(
            cfg,
            ctx,
            ov.as_ref(),
            false,
            files_only,
            include_root_dir,
            Vec::<WalkedFile>::new,
            |local, entry, _bytes| {
                local.push(entry.to_owned_file());
            },
            |mut local| {
                if !local.is_empty() {
                    if let Ok(mut g) = out_entries.lock() {
                        g.append(&mut local);
                    }
                }
            },
        )?;

        let files = out_entries.into_inner().unwrap_or_default();
        Ok(WalkOutcome {
            files,
            skipped_ignored: outcome.skipped_ignored,
            errors: outcome.errors,
            aborted: outcome.aborted,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_entries_parallel<S, Init, Visit, Flush>(
        cfg: &WalkConfig<'_>,
        ctx: &ExecCtx,
        ov: Option<&Override>,
        cache_small_bytes: bool,
        files_only: bool,
        include_root_dir: bool,
        init_worker: Init,
        visit: Visit,
        flush_worker: Flush,
    ) -> Result<VisitOutcome, String>
    where
        S: Send,
        Init: Fn() -> S + Sync,
        Visit: Fn(&mut S, &WalkedEntryRef<'_>, Option<Arc<Vec<u8>>>) + Sync,
        Flush: Fn(S) + Sync,
    {
        Self::visit_entries_parallel_indexed(
            cfg,
            ctx,
            ov,
            cache_small_bytes,
            files_only,
            include_root_dir,
            None,
            init_worker,
            visit,
            flush_worker,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn visit_entries_parallel_indexed<S, Init, Visit, Flush>(
        cfg: &WalkConfig<'_>,
        ctx: &ExecCtx,
        ov: Option<&Override>,
        cache_small_bytes: bool,
        files_only: bool,
        include_root_dir: bool,
        trigram_query: Option<&TrigramQuery>,
        init_worker: Init,
        visit: Visit,
        flush_worker: Flush,
    ) -> Result<VisitOutcome, String>
    where
        S: Send,
        Init: Fn() -> S + Sync,
        Visit: Fn(&mut S, &WalkedEntryRef<'_>, Option<Arc<Vec<u8>>>) + Sync,
        Flush: Fn(S) + Sync,
    {
        if cfg.roots.is_empty() {
            return Ok(VisitOutcome {
                errors: Vec::new(),
                skipped_ignored: 0,
                aborted: false,
            });
        }
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return Ok(VisitOutcome {
                errors: Vec::new(),
                skipped_ignored: 0,
                aborted: true,
            });
        }

        let cache = workspace_cache::global();
        let cache_active = !ctx.stats.ephemeral && cache.is_enabled();
        // Cache eligibility is decoupled from walk filter semantics: with
        // `no_ignore`, `standard_filters` changes nothing about the walk, so
        // `grep` (always hidden+no_ignore) shares the `(hidden=true,
        // no_ignore=true)` tree records with `rg --hidden -u`.
        //
        // An ignore file above the root lies outside the watched tree, so ignore-aware walks
        // compare the current content of those files before trusting a cached snapshot.
        let cache_usable = cache_active
            && (cfg.standard_filters || cfg.no_ignore)
            && cfg.roots.len() == 1
            && cfg.roots[0].is_dir()
            && (cfg.no_ignore || sync_ignore_rules(&cfg.roots[0], Some(ctx)));
        let active_tq = trigram_query.filter(|q| !q.is_all());
        let mut lead_guard: Option<TreeBuildGuard> = None;
        if cache_usable {
            let hot_tree = if ov.is_none() {
                match cache.get_or_lead_tree(
                    &cfg.roots[0],
                    cfg.hidden,
                    cfg.no_ignore,
                    cfg.max_depth,
                    Some(&ctx.stats.abort_flag),
                ) {
                    TreeLookup::Hit(tree) => Some(tree),
                    TreeLookup::Lead(guard) => {
                        lead_guard = Some(guard);
                        None
                    }
                    TreeLookup::Bypass => None,
                }
            } else if !ov.is_some_and(|o| (!cfg.no_ignore || !cfg.hidden) && o.num_whitelists() > 0) {
                cache.get_tree(&cfg.roots[0], cfg.hidden, cfg.no_ignore, cfg.max_depth)
            } else {
                None
            };
            if let Some(tree) = hot_tree {
                let entries = &tree.entries;
                let tree_root = tree.root.as_path();
                let existing_idx = tree.get_trigram_index();
                let cand_ids: Option<Vec<u32>> = match (existing_idx.as_ref(), active_tq) {
                    (Some(idx), Some(tq)) => idx.evaluate(tq),
                    _ => None,
                };

                let build_warm_index = existing_idx.is_none()
                    && cache_small_bytes
                    && cfg.types.is_empty()
                    && ov.is_none()
                    && !entries.is_empty()
                    && !tree.index_building.swap(true, Ordering::AcqRel);
                struct WarmBuildReset<'a>(&'a AtomicBool, bool);
                impl Drop for WarmBuildReset<'_> {
                    fn drop(&mut self) {
                        if self.1 {
                            self.0.store(false, Ordering::Release);
                        }
                    }
                }
                let _warm_reset = WarmBuildReset(&tree.index_building, build_warm_index);

                let visit_one_cached =
                    |state: &mut S,
                     e: &CachedFileEntry,
                     display_ref: &DisplayPrefix,
                     preloaded: Option<Arc<Vec<u8>>>| {
                        if files_only && !e.is_file {
                            return;
                        }
                        if ctx.root.is_some()
                            && e.is_symlink
                            && ctx
                                .resolve_path(
                                    cfg.cwd,
                                    &e.abs_path.to_string_lossy(),
                                    PathAccess::Read,
                                )
                                .is_err()
                        {
                            return;
                        }
                        if !cfg.types.matches(&e.abs_path, &e.ext_lower, e.is_dir) {
                            return;
                        }
                        if !e.is_dir && cfg.name_filter.is_some_and(|nf| !nf.allows(&e.file_name)) {
                            return;
                        }
                        if let Some(ov_ref) = ov {
                            if !Self::override_allows(ov_ref, &e.abs_path, e.is_dir) {
                                return;
                            }
                        }
                        let rel = if !e.rel_path.is_empty() {
                            display_ref.format_rel(&e.rel_path)
                        } else {
                            display_ref.format_walk_entry(tree_root, &e.abs_path, None)
                        };
                        let walked = WalkedEntryRef {
                            multi_root_depth: None,
                            abs_path: &e.abs_path,
                            rel_path: rel,
                            file_name: &e.file_name,
                            ext_lower: &e.ext_lower,
                            is_dir: e.is_dir,
                            is_file: e.is_file,
                            is_symlink: e.is_symlink,
                            watched: true,
                        };
                        let preloaded = if cache_small_bytes && e.is_file {
                            preloaded.or_else(|| cache.tree_bytes(&e.abs_path, &tree))
                        } else {
                            preloaded
                        };
                        visit(state, &walked, preloaded);
                    };

                if !entries.is_empty() {
                    let display_prefix = DisplayPrefix::resolve(cfg.cwd, tree_root);
                    if let Some(cands) = cand_ids {
                        if !cands.is_empty() {
                            if cands.len() <= 32 {
                                let mut state = init_worker();
                                for &fid in &cands {
                                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                        break;
                                    }
                                    if let Some(e) = entries.get(fid as usize) {
                                        visit_one_cached(&mut state, e, &display_prefix, None);
                                    }
                                }
                                flush_worker(state);
                            } else {
                                const STEAL_CHUNK: usize = 8;
                                let _permit = WalkPermit::acquire();
                                let workers = _permit.threads().min(cands.len()).max(1);
                                let next_idx = AtomicUsize::new(0);
                                let cands_ref = &cands;
                                std::thread::scope(|s| {
                                    for _ in 0..workers {
                                        let init_ref = &init_worker;
                                        let flush_ref = &flush_worker;
                                        let next_ref = &next_idx;
                                        let display_ref = &display_prefix;
                                        let visit_one_ref = &visit_one_cached;
                                        s.spawn(move || {
                                            let mut state = init_ref();
                                            loop {
                                                let start = next_ref
                                                    .fetch_add(STEAL_CHUNK, Ordering::Relaxed);
                                                if start >= cands_ref.len() {
                                                    break;
                                                }
                                                let end =
                                                    (start + STEAL_CHUNK).min(cands_ref.len());
                                                for &fid in &cands_ref[start..end] {
                                                    if ctx
                                                        .stats
                                                        .abort_flag
                                                        .load(Ordering::Relaxed)
                                                    {
                                                        break;
                                                    }
                                                    if let Some(e) = entries.get(fid as usize) {
                                                        visit_one_ref(
                                                            &mut state,
                                                            e,
                                                            display_ref,
                                                            None,
                                                        );
                                                    }
                                                }
                                                if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                                    break;
                                                }
                                            }
                                            flush_ref(state);
                                        });
                                    }
                                });
                            }
                        }
                    } else if build_warm_index {
                        let warm_watcher_snap = cache.snapshot_watcher_for_root(&tree.root);
                        let warm_start_ns = workspace_cache::now_unix_ns();
                        const STEAL_CHUNK: usize = 16;
                        let _permit = WalkPermit::acquire();
                        let workers = _permit.threads().min(entries.len()).max(1);
                        let next_idx = AtomicUsize::new(0);
                        let shared_extracts: Mutex<Vec<(usize, FileExtract)>> =
                            Mutex::new(Vec::with_capacity(entries.len()));
                        let shared_dir_meta = workspace_cache::SharedDirMetaCache::new(&tree.root);
                        std::thread::scope(|s| {
                            for _ in 0..workers {
                                let init_ref = &init_worker;
                                let flush_ref = &flush_worker;
                                let next_ref = &next_idx;
                                let display_ref = &display_prefix;
                                let visit_one_ref = &visit_one_cached;
                                let extracts_ref = &shared_extracts;
                                let shared_dm_ref = &shared_dir_meta;
                                s.spawn(move || {
                                    let mut state = init_ref();
                                    let mut scratch = TrigramScratch::new();
                                    let mut dir_meta =
                                        workspace_cache::DirMetaCache::new(shared_dm_ref);
                                    let mut local_ex: Vec<(usize, FileExtract)> = Vec::new();
                                    loop {
                                        let start =
                                            next_ref.fetch_add(STEAL_CHUNK, Ordering::Relaxed);
                                        if start >= entries.len() {
                                            break;
                                        }
                                        let end = (start + STEAL_CHUNK).min(entries.len());
                                        for (offset, e) in entries[start..end].iter().enumerate() {
                                            let idx_pos = start + offset;
                                            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                                break;
                                            }
                                            let preloaded = if e.is_file && !e.is_symlink {
                                                read_and_extract_for_index(
                                                    &e.abs_path,
                                                    cache,
                                                    &mut dir_meta,
                                                    &mut scratch,
                                                    &mut local_ex,
                                                    idx_pos,
                                                )
                                            } else if e.is_file {
                                                local_ex.push((
                                                    idx_pos,
                                                    FileExtract {
                                                        meta: IndexedFileMeta::unindexed(0, 0, 0, 0),
                                                        trigrams: Vec::new(),
                                                    },
                                                ));
                                                None
                                            } else {
                                                local_ex.push((
                                                    idx_pos,
                                                    FileExtract {
                                                        meta: IndexedFileMeta::not_file(),
                                                        trigrams: Vec::new(),
                                                    },
                                                ));
                                                None
                                            };
                                            visit_one_ref(&mut state, e, display_ref, preloaded);
                                        }
                                        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                            break;
                                        }
                                    }
                                    flush_ref(state);
                                    if !local_ex.is_empty() {
                                        if let Ok(mut g) = extracts_ref.lock() {
                                            g.append(&mut local_ex);
                                        }
                                    }
                                });
                            }
                        });
                        if !ctx.stats.abort_flag.load(Ordering::Relaxed) {
                            if shared_dir_meta.saw_case_sensitive() {
                                cache.unwatch_root(&tree.root);
                            } else if let Some((dw, pre_reset, pre_mut)) = warm_watcher_snap {
                                if let Ok(mut pairs) = shared_extracts.into_inner() {
                                    if pairs.len() == entries.len() {
                                        pairs.sort_unstable_by_key(|(i, _)| *i);
                                        let paths: Vec<PathBuf> =
                                            entries.iter().map(|e| e.abs_path.clone()).collect();
                                        let rels: Vec<String> =
                                            entries.iter().map(|e| e.rel_path.clone()).collect();
                                        let exts: Vec<FileExtract> =
                                            pairs.into_iter().map(|(_, ex)| ex).collect();
                                        let built = Arc::new(WorkspaceTrigramIndex::build(
                                            &paths,
                                            exts,
                                            warm_start_ns,
                                        ));
                                        if built.has_case_collision() {
                                            cache.unwatch_root(&tree.root);
                                        } else if tree.set_trigram_index_if_unchanged(
                                            &dw,
                                            pre_reset,
                                            pre_mut,
                                            built.clone(),
                                        ) {
                                            cache.schedule_disk_index_save(
                                                &dw,
                                                tree.hidden,
                                                tree.no_ignore,
                                                tree.max_depth,
                                                built,
                                                rels,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        const STEAL_CHUNK: usize = 16;
                        let _permit = WalkPermit::acquire();
                        let workers = _permit.threads().min(entries.len()).max(1);
                        let next_idx = AtomicUsize::new(0);
                        std::thread::scope(|s| {
                            for _ in 0..workers {
                                let init_ref = &init_worker;
                                let flush_ref = &flush_worker;
                                let next_ref = &next_idx;
                                let display_ref = &display_prefix;
                                let visit_one_ref = &visit_one_cached;
                                s.spawn(move || {
                                    let mut state = init_ref();
                                    loop {
                                        let start =
                                            next_ref.fetch_add(STEAL_CHUNK, Ordering::Relaxed);
                                        if start >= entries.len() {
                                            break;
                                        }
                                        let end = (start + STEAL_CHUNK).min(entries.len());
                                        for e in &entries[start..end] {
                                            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                                break;
                                            }
                                            visit_one_ref(&mut state, e, display_ref, None);
                                        }
                                        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                            break;
                                        }
                                    }
                                    flush_ref(state);
                                });
                            }
                        });
                    }
                }
                if !tree.watcher.matches_root(&cfg.roots[0]) {
                    return Err("search root changed during search".into());
                }
                return Ok(VisitOutcome {
                    errors: Vec::new(),
                    skipped_ignored: tree.skipped_ignored,
                    aborted: ctx.stats.abort_flag.load(Ordering::Relaxed),
                });
            }
        }

        let permit = WalkPermit::acquire();
        // Build output and dependency caches are pruned by default whether or not a `.gitignore`
        // or `.git` exists nearby; `-u` / `-I` (`no_ignore`) is the escape hatch, and a noise
        // directory named as a search root is always walked (see `build_walk`).
        let apply_default_noise = cfg.standard_filters && !cfg.no_ignore;
        let canon_single_root: Option<PathBuf> = if cache.is_enabled()
            && (cfg.standard_filters || cfg.no_ignore)
            && cfg.roots.len() == 1
            && cfg.roots[0].is_dir()
        {
            Some(canonicalize_clean(&cfg.roots[0]).unwrap_or_else(|_| cfg.roots[0].clone()))
        } else {
            None
        };
        let want_watched_walk = cache_usable;
        let can_preload_disk = cache.is_enabled()
            && canon_single_root
                .as_deref()
                .is_some_and(|r| !cache.dir_or_ancestor_case_sensitive(r))
            && ((want_watched_walk && ov.is_none())
                || (ctx.stats.ephemeral && active_tq.is_some()));

        // Overlap `.fidx` disk load+verify with `begin_watched_walk` startup on fresh sessions.
        let (walk_ticket, disk_index) =
            if want_watched_walk && can_preload_disk {
                std::thread::scope(|s| {
                    let root_for_disk = canon_single_root.as_deref();
                    let h = s.spawn(move || {
                        root_for_disk
                            .and_then(|r| {
                                load_disk_index(r, cfg.hidden, cfg.no_ignore, cfg.max_depth)
                            })
                            .map(Arc::new)
                    });
                    let wt = cache.begin_watched_walk(&cfg.roots[0]);
                    let di = h.join().ok().flatten();
                    (wt, di)
                })
            } else {
                let wt = if want_watched_walk {
                    cache.begin_watched_walk(&cfg.roots[0])
                } else {
                    None
                };
                let di = if can_preload_disk {
                    canon_single_root
                        .as_ref()
                        .and_then(|r| load_disk_index(r, cfg.hidden, cfg.no_ignore, cfg.max_depth))
                        .map(Arc::new)
                } else {
                    None
                };
                (wt, di)
            };
        let (reset_epoch_before, mutation_seq_before) = walk_ticket
            .as_ref()
            .map(|(dw, _)| dw.snapshot_epochs())
            .unwrap_or((0, 0));
        let walk_start_ns = workspace_cache::now_unix_ns();
        // Only populate the unfiltered `(root, hidden, no_ignore, max_depth)` cache when no glob overrides filter the walk.
        let record_tree = walk_ticket.is_some() && ov.is_none();
        let root_is_canonical = record_tree
            && canon_single_root
                .as_ref()
                .is_some_and(|c| workspace_cache::paths_equal_raw(&cfg.roots[0], c));
        let saw_reparse_dir = AtomicBool::new(false);
        let collect_small_bytes = cache_small_bytes && record_tree;
        let disk_index = if record_tree || (ctx.stats.ephemeral && active_tq.is_some()) {
            disk_index
        } else {
            None
        };
        let disk_cand_bits: Option<Arc<Vec<bool>>> = match (disk_index.as_ref(), active_tq) {
            (Some(di), Some(tq)) => di.evaluate_bitset(tq).map(Arc::new),
            _ => None,
        };

        let mut wb = build_walk(
            cfg.roots,
            cfg.standard_filters,
            cfg.hidden,
            cfg.no_ignore,
            cfg.max_depth,
            apply_default_noise,
            permit.threads(),
        );
        if let Some(ov_ref) = ov {
            wb.overrides(ov_ref.clone());
        }

        let collected_tree: Arc<Mutex<Vec<(CachedFileEntry, ColdEntryIndex)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let collected_bytes: SharedCachedByteRecords = Arc::new(Mutex::new(Vec::new()));
        let collected_binaries: SharedBinaryProbeRecords = Arc::new(Mutex::new(Vec::new()));
        let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let base_root = cfg.roots[0].clone();
        let single_root_display: Option<DisplayPrefix> =
            (cfg.roots.len() == 1).then(|| DisplayPrefix::resolve(cfg.cwd, &base_root));

        struct WorkerFlush<'a, S, Flush: Fn(S) + Sync> {
            state: Option<S>,
            flush_fn: &'a Flush,
            local_tree: Vec<(CachedFileEntry, ColdEntryIndex)>,
            local_bytes: Vec<CachedByteRecord>,
            local_bytes_total: usize,
            local_binaries: Vec<BinaryProbeRecord>,
            local_errs: Vec<String>,
            tri_scratch: TrigramScratch,
            dir_meta: workspace_cache::DirMetaCache<'a>,
            shared_tree: Arc<Mutex<Vec<(CachedFileEntry, ColdEntryIndex)>>>,
            shared_bytes: SharedCachedByteRecords,
            shared_binaries: SharedBinaryProbeRecords,
            shared_errs: Arc<Mutex<Vec<String>>>,
        }
        impl<S, Flush: Fn(S) + Sync> Drop for WorkerFlush<'_, S, Flush> {
            fn drop(&mut self) {
                if let Some(s) = self.state.take() {
                    (self.flush_fn)(s);
                }
                if !self.local_tree.is_empty() {
                    if let Ok(mut g) = self.shared_tree.lock() {
                        g.append(&mut self.local_tree);
                    }
                }
                if !self.local_bytes.is_empty() {
                    if let Ok(mut g) = self.shared_bytes.lock() {
                        g.append(&mut self.local_bytes);
                    }
                }
                if !self.local_binaries.is_empty() {
                    if let Ok(mut g) = self.shared_binaries.lock() {
                        g.append(&mut self.local_binaries);
                    }
                }
                if !self.local_errs.is_empty() {
                    if let Ok(mut g) = self.shared_errs.lock() {
                        g.append(&mut self.local_errs);
                    }
                }
            }
        }

        let shared_dir_meta = workspace_cache::SharedDirMetaCache::new(&cfg.roots[0]);
        std::thread::scope(|_scope| {
            wb.build_parallel().run(|| {
                let mut wf = WorkerFlush {
                    state: Some(init_worker()),
                    flush_fn: &flush_worker,
                    local_tree: Vec::new(),
                    local_bytes: Vec::new(),
                    local_bytes_total: 0,
                    local_binaries: Vec::new(),
                    local_errs: Vec::new(),
                    tri_scratch: TrigramScratch::new(),
                    dir_meta: workspace_cache::DirMetaCache::new(&shared_dir_meta),
                    shared_tree: collected_tree.clone(),
                    shared_bytes: collected_bytes.clone(),
                    shared_binaries: collected_binaries.clone(),
                    shared_errs: errors.clone(),
                };
                let visit_ref = &visit;
                let saw_reparse_ref = &saw_reparse_dir;
                let base_root_w = base_root.clone();
                let root_disp_ref = single_root_display.as_ref();
                let disk_idx_ref = disk_index.as_deref();
                let disk_bits_ref = disk_cand_bits.as_deref();

                Box::new(move |entry| {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return WalkState::Quit;
                    }
                    let e = match entry {
                        Ok(e) => e,
                        Err(err) => {
                            wf.local_errs.push(err.to_string());
                            return WalkState::Continue;
                        }
                    };
                    if !include_root_dir && e.depth() == 0 && e.file_type().is_some_and(|t| t.is_dir()) {
                        return WalkState::Continue;
                    }
                    if ctx.root.is_some()
                        && e.path_is_symlink()
                        && ctx
                            .resolve_path(cfg.cwd, &e.path().to_string_lossy(), PathAccess::Read)
                            .is_err()
                    {
                        return WalkState::Continue;
                    }
                    let path = e.path();
                    let ft = e.file_type();
                    let is_f = ft.map(|t| t.is_file()).unwrap_or(false);
                    let is_d = ft.map(|t| t.is_dir()).unwrap_or(false);
                    let is_l = ft.map(|t| t.is_symlink()).unwrap_or(false);
                    if record_tree && ((is_d && e.depth() > 0) || is_l) {
                        let is_reparse = is_l
                            || e.path_is_symlink()
                            || e.metadata().is_ok_and(|m| {
                                #[cfg(windows)]
                                {
                                    (m.file_attributes() & 0x0400) != 0
                                }
                                #[cfg(not(windows))]
                                {
                                    let _ = m;
                                    false
                                }
                            });
                        if is_reparse {
                            saw_reparse_ref.store(true, Ordering::Relaxed);
                        }
                    }
                    let file_name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string();
                    let ext_lower = if is_f {
                        path.extension()
                            .and_then(|x| x.to_str())
                            .map(|x| x.to_ascii_lowercase())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };

                    // Preserve files, symlinks, and non-root directories in the cached snapshot.
                    let rel_from_base: Option<String> =
                        if record_tree || root_disp_ref.is_some() || disk_idx_ref.is_some() {
                            Some(if let Ok(r) = path.strip_prefix(&base_root_w) {
                                let s = r.to_string_lossy();
                                if s.is_empty() {
                                    ".".to_string()
                                } else if memchr::memchr(b'\\', s.as_bytes()).is_none() {
                                    s.into_owned()
                                } else {
                                    s.replace('\\', "/")
                                }
                            } else {
                                format_path_display(&base_root_w, path)
                            })
                        } else {
                            None
                        };

                    // Check disk index hit via directory metadata (ZERO File::open syscalls for unchanged files!).
                    let mut disk_reused_id: Option<u32> = None;
                    if is_f && !is_l && !e.path_is_symlink() {
                        if let (Some(di), Some(rel_k)) = (disk_idx_ref, rel_from_base.as_deref()) {
                            if let Some(&old_fid) = di.rel_to_id.get(rel_k) {
                                if let Ok(m) = e.metadata() {
                                    let is_reparse_file = {
                                        #[cfg(windows)]
                                        {
                                            (m.file_attributes() & 0x0400) != 0
                                        }
                                        #[cfg(not(windows))]
                                        {
                                            false
                                        }
                                    };
                                    if !is_reparse_file
                                        && !m.file_type().is_symlink()
                                        && m.is_file()
                                    {
                                        let (sz, mt) = workspace_cache::metadata_sig(&m);
                                        let (chgt, fid) = wf.dir_meta.lookup(path);
                                        let dm = di.files[old_fid as usize].1;
                                        let not_racy = di.indexed_at_ns == 0
                                            || (mt < di.indexed_at_ns
                                                && workspace_cache::filetime_to_unix_ns(chgt)
                                                    < di.indexed_at_ns);
                                        if dm.is_file()
                                            && dm.size == sz
                                            && dm.mtime_ns == mt
                                            && dm.change_time != 0
                                            && dm.change_time == chgt
                                            && dm.file_id == fid
                                            && not_racy
                                        {
                                            disk_reused_id = Some(old_fid);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let tree_slot_idx: Option<usize> =
                        if record_tree && (is_f || is_l || (is_d && e.depth() > 0)) {
                            let init_idx = if !is_f {
                                ColdEntryIndex::NotFile
                            } else if let Some(old_fid) = disk_reused_id {
                                ColdEntryIndex::Reuse(old_fid)
                            } else {
                                ColdEntryIndex::Unindexed
                            };
                            let pos = wf.local_tree.len();
                            wf.local_tree.push((
                                CachedFileEntry {
                                    abs_path: path.to_path_buf(),
                                    rel_path: rel_from_base.clone().unwrap_or_default(),
                                    file_name: file_name.clone(),
                                    ext_lower: ext_lower.clone(),
                                    is_dir: is_d,
                                    is_file: is_f,
                                    is_symlink: is_l,
                                },
                                init_idx,
                            ));
                            Some(pos)
                        } else {
                            None
                        };

                    if files_only && !is_f {
                        return WalkState::Continue;
                    }
                    if !cfg.types.matches(path, &ext_lower, is_d) {
                        return WalkState::Continue;
                    }
                    if !is_d && cfg.name_filter.is_some_and(|nf| !nf.allows(&file_name)) {
                        return WalkState::Continue;
                    }
                    if let Some(ov_ref) = ov {
                        if !Self::override_allows(ov_ref, path, is_d) {
                            return WalkState::Continue;
                        }
                    }

                    // FAST COLD-PRUNE: if file is unchanged in `.fidx` and pruned by TrigramQuery,
                    // skip opening, reading, and searching it completely!
                    if let (Some(old_fid), Some(bits)) = (disk_reused_id, disk_bits_ref) {
                        if !bits.get(old_fid as usize).copied().unwrap_or(true) {
                            return WalkState::Continue;
                        }
                    }

                    let preloaded = if collect_small_bytes && is_f {
                        if let Some(cached) = cache.probe_raw_watched_bytes(path) {
                            if let Ok(f) = fs::File::open(path) {
                                if workspace_cache::file_link_count(&f) == 1 {
                                    if disk_reused_id.is_none() {
                                        if let (Some(slot), Ok(m)) = (tree_slot_idx, f.metadata()) {
                                            let (sz, mt) = workspace_cache::metadata_sig(&m);
                                            let (chgt, fid) = wf.dir_meta.lookup(path);
                                            let ex = extract_file_index(
                                                &cached,
                                                sz,
                                                mt,
                                                chgt,
                                                fid,
                                                &mut wf.tri_scratch,
                                            );
                                            wf.local_tree[slot].1 = ColdEntryIndex::Fresh(ex);
                                        }
                                    }
                                    Some(cached)
                                } else {
                                    // External hard link added after caching: evict bytes, mark all
                                    // live indexes dirty, and stream fresh bytes from disk.
                                    cache.evict_cached_file(path);
                                    None
                                }
                            } else {
                                cache.evict_cached_file(path);
                                None
                            }
                        } else {
                            fs::File::open(path).ok().and_then(|mut f| {
                                let m = f.metadata().ok()?;
                                let is_reparse_file = {
                                    #[cfg(windows)]
                                    {
                                        (m.file_attributes() & 0x0400) != 0
                                    }
                                    #[cfg(not(windows))]
                                    {
                                        false
                                    }
                                };
                                let can_cache_entry = !is_l
                                    && !e.path_is_symlink()
                                    && !m.file_type().is_symlink()
                                    && !is_reparse_file
                                    && m.is_file()
                                    && workspace_cache::file_link_count(&f) == 1;
                                let (sz, mt) = workspace_cache::metadata_sig(&m);
                                let (chgt, fid) = if can_cache_entry && disk_reused_id.is_none() {
                                    wf.dir_meta.lookup(path)
                                } else {
                                    (0, 0)
                                };
                                if sz <= workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES as u64 {
                                    let mut bytes = Vec::with_capacity(sz as usize);
                                    std::io::Read::take(
                                        &mut f,
                                        (workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES + 1) as u64,
                                    )
                                    .read_to_end(&mut bytes)
                                    .ok()?;
                                    if bytes.len() > workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES {
                                        return None;
                                    }
                                    let arc_bytes = Arc::new(bytes);
                                    if can_cache_entry {
                                        if disk_reused_id.is_none() {
                                            if let Some(slot) = tree_slot_idx {
                                                let ex = extract_file_index(
                                                    &arc_bytes,
                                                    sz,
                                                    mt,
                                                    chgt,
                                                    fid,
                                                    &mut wf.tri_scratch,
                                                );
                                                wf.local_tree[slot].1 = ColdEntryIndex::Fresh(ex);
                                            }
                                        }
                                        let sample = &arc_bytes[..arc_bytes.len().min(8192)];
                                        if workspace_cache::is_binary_sample(sample) {
                                            wf.local_binaries.push((path.to_path_buf(), sz, mt));
                                        } else if wf.local_bytes_total < 8 * 1024 * 1024 {
                                            wf.local_bytes_total += arc_bytes.len();
                                            wf.local_bytes.push((
                                                path.to_path_buf(),
                                                sz,
                                                mt,
                                                arc_bytes.clone(),
                                            ));
                                        }
                                    }
                                    Some(arc_bytes)
                                } else {
                                    if can_cache_entry {
                                        if disk_reused_id.is_none() {
                                            if let Some(slot) = tree_slot_idx {
                                                wf.local_tree[slot].1 = ColdEntryIndex::Fresh(
                                                    FileExtract {
                                                        meta: IndexedFileMeta::unindexed(
                                                            sz, mt, chgt, fid,
                                                        ),
                                                        trigrams: Vec::new(),
                                                    },
                                                );
                                            }
                                        }
                                        let mut probe = [0u8; 8192];
                                        if let Ok(n) = f.read(&mut probe) {
                                            if workspace_cache::is_binary_sample(&probe[..n]) {
                                                wf.local_binaries.push((path.to_path_buf(), sz, mt));
                                            }
                                        }
                                    }
                                    None
                                }
                            })
                        }
                    } else {
                        None
                    };

                    let rel = match (root_disp_ref, rel_from_base.as_deref()) {
                        (Some(dp), Some(r)) => dp.format_rel(r),
                        _ => std::borrow::Cow::Owned(format_path_display(cfg.cwd, path)),
                    };
                    let walked = WalkedEntryRef {
                        multi_root_depth: (cfg.roots.len() > 1).then_some(e.depth()),
                        abs_path: path,
                        rel_path: rel,
                        file_name: &file_name,
                        ext_lower: &ext_lower,
                        is_dir: is_d,
                        is_file: is_f,
                        is_symlink: is_l,
                        watched: record_tree,
                    };
                    if let Some(ref mut s) = wf.state {
                        visit_ref(s, &walked, preloaded);
                    }
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        WalkState::Quit
                    } else {
                        WalkState::Continue
                    }
                })
            });
        });

        let aborted = ctx.stats.abort_flag.load(Ordering::Relaxed);
        let errs = errors
            .lock()
            .map_err(|_| "lock poisoned".to_string())?
            .clone();
        let skipped_ignored =
            Self::count_skipped_root(cfg.roots, cfg.hidden, cfg.no_ignore, apply_default_noise);

        if let Some((dw, _)) = &walk_ticket {
            if !dw.matches_root(&cfg.roots[0]) {
                return Err("search root changed during search".into());
            }
        }
        if let Some((dw, tree_epoch)) =
            walk_ticket.filter(|_| record_tree && errs.is_empty() && !aborted)
        {
            let mut tree_pairs =
                std::mem::take(&mut *collected_tree.lock().unwrap_or_else(|e| e.into_inner()));
            let canon_root = canon_single_root
                .clone()
                .unwrap_or_else(|| canonicalize_clean(&cfg.roots[0]).unwrap_or_else(|_| cfg.roots[0].clone()));

            // Normalize abs_path against canon_root so trigram index `path_to_id` matches
            // `TreeRecord.entries[i].abs_path` and watcher invalidation keys identically.
            for (e, _) in &mut tree_pairs {
                if !e.rel_path.is_empty() && e.rel_path != "." && !e.rel_path.starts_with("..") {
                    e.abs_path = canon_root.join(e.rel_path.replace('/', "\\"));
                }
            }

            let epoch_clean = dw.is_unchanged(reset_epoch_before, mutation_seq_before);
            let can_build_index =
                epoch_clean && (cache_small_bytes || disk_index.is_some()) && !tree_pairs.is_empty();

            let (tree_vec, built_idx, should_persist): (
                Vec<CachedFileEntry>,
                Option<Arc<WorkspaceTrigramIndex>>,
                bool,
            ) = if can_build_index {
                if let Some(ref di) = disk_index {
                    let mut all_exact = tree_pairs.len() == di.files.len();
                    if all_exact {
                        let mut seen = vec![false; di.files.len()];
                        for (e, ci) in &tree_pairs {
                            match ci {
                                ColdEntryIndex::Reuse(old_fid) => {
                                    let idx = *old_fid as usize;
                                    if idx >= seen.len() || seen[idx] {
                                        all_exact = false;
                                        break;
                                    }
                                    seen[idx] = true;
                                }
                                ColdEntryIndex::NotFile => {
                                    if let Some(&old_fid) = di.rel_to_id.get(&e.rel_path) {
                                        let idx = old_fid as usize;
                                        if idx < seen.len()
                                            && !seen[idx]
                                            && !di.files[idx].1.is_file()
                                        {
                                            seen[idx] = true;
                                            continue;
                                        }
                                    }
                                    all_exact = false;
                                    break;
                                }
                                _ => {
                                    all_exact = false;
                                    break;
                                }
                            }
                        }
                    }

                    if all_exact {
                        let mut ordered: Vec<Option<CachedFileEntry>> =
                            (0..di.files.len()).map(|_| None).collect();
                        for (e, ci) in tree_pairs {
                            let old_fid = match ci {
                                ColdEntryIndex::Reuse(fid) => fid as usize,
                                _ => *di.rel_to_id.get(&e.rel_path).unwrap_or(&0) as usize,
                            };
                            ordered[old_fid] = Some(e);
                        }
                        let entries: Vec<CachedFileEntry> =
                            ordered.into_iter().flatten().collect();
                        let paths: Vec<PathBuf> =
                            entries.iter().map(|e| e.abs_path.clone()).collect();
                        let reuse_map: Vec<Option<u32>> =
                            (0..entries.len() as u32).map(Some).collect();
                        let idx = Arc::new(WorkspaceTrigramIndex::build_merged_from_disk(
                            di,
                            &paths,
                            &reuse_map,
                            Vec::new(),
                            walk_start_ns,
                        ));
                        (entries, Some(idx), false)
                    } else {
                        let mut entries = Vec::with_capacity(tree_pairs.len());
                        let mut paths = Vec::with_capacity(tree_pairs.len());
                        let mut reuse_map = Vec::with_capacity(tree_pairs.len());
                        let mut fresh = Vec::new();
                        for (i, (e, ci)) in tree_pairs.into_iter().enumerate() {
                            paths.push(e.abs_path.clone());
                            entries.push(e);
                            match ci {
                                ColdEntryIndex::Reuse(old_fid) => reuse_map.push(Some(old_fid)),
                                ColdEntryIndex::Fresh(ex) => {
                                    reuse_map.push(None);
                                    fresh.push((i, ex));
                                }
                                ColdEntryIndex::NotFile => {
                                    reuse_map.push(None);
                                    fresh.push((
                                        i,
                                        FileExtract {
                                            meta: IndexedFileMeta::not_file(),
                                            trigrams: Vec::new(),
                                        },
                                    ));
                                }
                                ColdEntryIndex::Unindexed => {
                                    reuse_map.push(None);
                                    fresh.push((
                                        i,
                                        FileExtract {
                                            meta: IndexedFileMeta::unindexed(0, 0, 0, 0),
                                            trigrams: Vec::new(),
                                        },
                                    ));
                                }
                            }
                        }
                        let idx = Arc::new(WorkspaceTrigramIndex::build_merged_from_disk(
                            di,
                            &paths,
                            &reuse_map,
                            fresh,
                            walk_start_ns,
                        ));
                        let persist = cache_small_bytes && cfg.types.is_empty();
                        (entries, Some(idx), persist)
                    }
                } else {
                    let mut entries = Vec::with_capacity(tree_pairs.len());
                    let mut paths = Vec::with_capacity(tree_pairs.len());
                    let mut extracts = Vec::with_capacity(tree_pairs.len());
                    for (e, ci) in tree_pairs {
                        paths.push(e.abs_path.clone());
                        entries.push(e);
                        match ci {
                            ColdEntryIndex::Fresh(ex) => extracts.push(ex),
                            ColdEntryIndex::NotFile => extracts.push(FileExtract {
                                meta: IndexedFileMeta::not_file(),
                                trigrams: Vec::new(),
                            }),
                            ColdEntryIndex::Reuse(_) | ColdEntryIndex::Unindexed => {
                                extracts.push(FileExtract {
                                    meta: IndexedFileMeta::unindexed(0, 0, 0, 0),
                                    trigrams: Vec::new(),
                                })
                            }
                        }
                    }
                    let idx =
                        Arc::new(WorkspaceTrigramIndex::build(&paths, extracts, walk_start_ns));
                    let persist = cache_small_bytes && cfg.types.is_empty();
                    (entries, Some(idx), persist)
                }
            } else {
                (tree_pairs.into_iter().map(|(e, _)| e).collect(), None, false)
            };

            let persist_rels: Option<Vec<String>> = if should_persist {
                Some(tree_vec.iter().map(|e| e.rel_path.clone()).collect())
            } else {
                None
            };

            let saw_cs = shared_dir_meta.saw_case_sensitive()
                || built_idx.as_ref().is_some_and(|i| i.has_case_collision());
            if saw_cs {
                cache.unwatch_root(&cfg.roots[0]);
            } else {
                let published_index = cache.put_tree_with_index(
                    &cfg.roots[0],
                    cfg.hidden,
                    cfg.no_ignore,
                    cfg.max_depth,
                    tree_vec,
                    skipped_ignored,
                    Some((dw.clone(), tree_epoch)),
                    Some((reset_epoch_before, mutation_seq_before)),
                    built_idx.clone(),
                );
                if published_index {
                    if let (Some(idx), Some(rels)) = (built_idx, persist_rels) {
                        cache.schedule_disk_index_save(
                            &dw,
                            cfg.hidden,
                            cfg.no_ignore,
                            cfg.max_depth,
                            idx,
                            rels,
                        );
                    }
                }
                if cache_small_bytes && dw.is_unchanged(reset_epoch_before, mutation_seq_before) {
                    let batch_bytes = std::mem::take(
                        &mut *collected_bytes.lock().unwrap_or_else(|e| e.into_inner()),
                    );
                    let batch_bins = std::mem::take(
                        &mut *collected_binaries.lock().unwrap_or_else(|e| e.into_inner()),
                    );
                    let can_fast_insert =
                        root_is_canonical && !saw_reparse_dir.load(Ordering::Relaxed);
                    if can_fast_insert {
                        cache.put_watched_walk_bytes_batch(
                            &dw,
                            reset_epoch_before,
                            mutation_seq_before,
                            batch_bytes,
                        );
                        cache.put_watched_walk_binary_batch(
                            &dw,
                            reset_epoch_before,
                            mutation_seq_before,
                            batch_bins,
                        );
                    } else {
                        cache.put_file_bytes_batch_for_walk(
                            &dw,
                            reset_epoch_before,
                            mutation_seq_before,
                            batch_bytes,
                        );
                        cache.put_binary_batch_for_walk(
                            &dw,
                            reset_epoch_before,
                            mutation_seq_before,
                            batch_bins,
                        );
                    }
                }
            }
        }
        drop(lead_guard);

        Ok(VisitOutcome {
            errors: errs,
            skipped_ignored,
            aborted,
        })
    }
}

// ============================================================================
// Built-in: `rg` / `grep` (parallel `WorkspaceWalk` + `grep-searcher` + `grep-regex`)
// ============================================================================

pub(super) const RG_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("ignore_case", Some('i'), Some("ignore-case")),
    FlagSpec::flag("smart_case", Some('S'), Some("smart-case")),
    FlagSpec::flag("case_sensitive", Some('s'), Some("case-sensitive")),
    FlagSpec::flag("fixed_strings", Some('F'), Some("fixed-strings")),
    FlagSpec::flag("word_regexp", Some('w'), Some("word-regexp")),
    FlagSpec::flag("invert_match", Some('v'), Some("invert-match")),
    FlagSpec::flag("line_number", Some('n'), Some("line-number")),
    FlagSpec::flag("no_line_number", Some('N'), Some("no-line-number")),
    FlagSpec::flag("files_with_matches", Some('l'), Some("files-with-matches")),
    FlagSpec::flag("count", Some('c'), Some("count")),
    FlagSpec::flag("counts", None, Some("counts")),
    FlagSpec::flag("files", None, Some("files")),
    FlagSpec::flag("quiet", Some('q'), Some("quiet")),
    FlagSpec::flag("only_matching", Some('o'), Some("only-matching")),
    FlagSpec::flag("hidden", Some('.'), Some("hidden")),
    FlagSpec::flag("no_ignore", Some('u'), Some("no-ignore")).with_aliases(&["no-ignore-vcs"]),
    FlagSpec::flag("with_filename", Some('H'), Some("with-filename")),
    FlagSpec::flag("no_filename", Some('h'), Some("no-filename")),
    FlagSpec::flag("no_filename", Some('I'), None),
    FlagSpec::flag("text", Some('a'), Some("text")),
    FlagSpec::flag("recursive", Some('r'), Some("recursive")),
    FlagSpec::flag("recursive", Some('R'), None),
    FlagSpec::flag("extended_regexp", None, Some("extended-regexp")),
    FlagSpec::flag("no_heading", None, Some("no-heading")),
    FlagSpec::opt_str("color", None, Some("color")),
    FlagSpec::str("glob", Some('g'), Some("glob")),
    FlagSpec::str("type", Some('t'), Some("type")),
    FlagSpec::str("type_not", Some('T'), Some("type-not")),
    FlagSpec::u64_range("max_count", Some('m'), Some("max-count"), 0, u64::MAX),
    FlagSpec::usize_range("max_depth", None, Some("max-depth"), 0, usize::MAX),
    FlagSpec::usize_range("before_context", Some('B'), Some("before-context"), 0, usize::MAX),
    FlagSpec::usize_range("after_context", Some('A'), Some("after-context"), 0, usize::MAX),
    FlagSpec::usize_range("context", Some('C'), Some("context"), 0, usize::MAX),
    FlagSpec::str("regexp", Some('e'), Some("regexp")),
    FlagSpec::str("encoding", Some('E'), Some("encoding")),
    FlagSpec::flag("no_messages", None, Some("no-messages")),
    FlagSpec::flag("line_regexp", Some('x'), Some("line-regexp")),
    FlagSpec::flag("multiline", Some('U'), Some("multiline")),
    FlagSpec::flag("no_multiline", None, Some("no-multiline")),
    FlagSpec::flag("multiline_dotall", None, Some("multiline-dotall")),
    FlagSpec::flag("no_multiline_dotall", None, Some("no-multiline-dotall")),
    FlagSpec::str("type_add", None, Some("type-add")),
    FlagSpec::usize_range("max_columns", Some('M'), Some("max-columns"), 0, usize::MAX),
    // `-r VALUE` is recognised by the parser when the value names a group.
    FlagSpec::str("replace", None, Some("replace")),
];

pub(super) const GREP_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("ignore_case", Some('i'), Some("ignore-case")),
    FlagSpec::flag("smart_case", Some('S'), Some("smart-case")),
    FlagSpec::flag("case_sensitive", None, Some("case-sensitive")),
    FlagSpec::flag("fixed_strings", Some('F'), Some("fixed-strings")),
    FlagSpec::flag("word_regexp", Some('w'), Some("word-regexp")),
    FlagSpec::flag("invert_match", Some('v'), Some("invert-match")),
    FlagSpec::flag("line_number", Some('n'), Some("line-number")),
    FlagSpec::flag("no_line_number", Some('N'), Some("no-line-number")),
    FlagSpec::flag("files_with_matches", Some('l'), Some("files-with-matches")),
    FlagSpec::flag("count", Some('c'), Some("count")),
    FlagSpec::flag("counts", None, Some("counts")),
    FlagSpec::flag("files", None, Some("files")),
    FlagSpec::flag("quiet", Some('q'), Some("quiet")),
    FlagSpec::flag("only_matching", Some('o'), Some("only-matching")),
    FlagSpec::flag("hidden", Some('.'), Some("hidden")),
    FlagSpec::flag("no_ignore", Some('u'), Some("no-ignore")).with_aliases(&["no-ignore-vcs"]),
    FlagSpec::flag("with_filename", Some('H'), Some("with-filename")),
    FlagSpec::flag("no_filename", Some('h'), Some("no-filename")),
    FlagSpec::flag("ignore_binary", Some('I'), None),
    FlagSpec::flag("text", Some('a'), Some("text")),
    FlagSpec::flag("recursive", Some('r'), Some("recursive")),
    FlagSpec::flag("recursive", Some('R'), None),
    FlagSpec::flag("extended_regexp", Some('E'), Some("extended-regexp")),
    FlagSpec::flag("no_heading", None, Some("no-heading")),
    FlagSpec::opt_str("color", None, Some("color")),
    FlagSpec::str("glob", Some('g'), Some("glob")),
    FlagSpec::str("type", Some('t'), Some("type")),
    FlagSpec::str("type_not", Some('T'), Some("type-not")),
    FlagSpec::u64_range("max_count", Some('m'), Some("max-count"), 0, u64::MAX),
    FlagSpec::usize_range("max_depth", None, Some("max-depth"), 0, usize::MAX),
    FlagSpec::usize_range("before_context", Some('B'), Some("before-context"), 0, usize::MAX),
    FlagSpec::usize_range("after_context", Some('A'), Some("after-context"), 0, usize::MAX),
    FlagSpec::usize_range("context", Some('C'), Some("context"), 0, usize::MAX),
    FlagSpec::str("regexp", Some('e'), Some("regexp")),
    FlagSpec::str("encoding", None, Some("encoding")),
    FlagSpec::flag("no_messages", Some('s'), Some("no-messages")),
    FlagSpec::flag("line_regexp", Some('x'), Some("line-regexp")),
    FlagSpec::str("include", None, Some("include")),
    FlagSpec::str("exclude", None, Some("exclude")),
    FlagSpec::str("exclude_dir", None, Some("exclude-dir")),
];

pub(super) struct SearchCommand {
    pub is_rg: bool,
    pub ctx: ExecCtx,
}

impl ShellCommand for SearchCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let is_rg = self.is_rg;
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;

            let code = tokio::task::spawn_blocking(move || {
                run_search_on_pipes(is_rg, &args, &cwd, &env, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_search_on_pipes(
    is_rg: bool,
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    mut stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let has_stdin = stdin_is_connected(&stdin);
    match run_search_sync(is_rg, args, cwd, has_stdin, Some(&mut stdin), Some(env), ctx) {
        Ok((code, out, err)) => {
            if !out.is_empty() {
                let _ = stdout.write_all(out.as_bytes());
            }
            if !err.is_empty() {
                let _ = stderr.write_all(err.as_bytes());
            }
            code
        }
        Err((code, err)) => {
            let _ = stderr.write_line(&err);
            code
        }
    }
}

struct SearchSink<'a> {
    matcher: &'a grep_regex::RegexMatcher,
    prefix_name: Option<&'a str>,
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    line_nums: bool,
    out: &'a mut String,
    count: u64,
    found_any: Option<&'a AtomicBool>,
    abort_flag: Option<&'a AtomicBool>,
    binary_offset: Option<u64>,
    line_output: LineOutput<'a>,
}

/// How each printed line is rendered, shared by every search path.
#[derive(Clone, Copy, Default)]
struct LineOutput<'a> {
    /// `rg -r TEXT`: printed instead of each match, with `$1` and `${name}` filled in.
    replace: Option<&'a str>,
    /// `rg -M N`: a line, its line ending included (or, under `-o`, a match), longer than `N`
    /// bytes is replaced by a short notice. `None` means no limit.
    max_columns: Option<usize>,
    /// GNU `grep`: end every printed line the way its source line ended, so a `\r\n` file
    /// is echoed as `\r\n` and a `\n` file as `\n`. `rg` normalizes to `\n`, except with
    /// `--replace`, whose output often becomes the new file.
    keep_eol: bool,
    /// `rg -o -c` counts matches, not lines.
    count_matches: bool,
    /// GNU `grep`: `-o` skips empty matches, prints nothing under `-v` and still separates groups.
    gnu: bool,
}

const OMITTED_MATCHING_LINE: &str = "[Omitted long matching line]";
const OMITTED_CONTEXT_LINE: &str = "[Omitted long context line]";

fn pattern_mentions_cr(pattern: &str, fixed: bool) -> bool {
    if pattern.contains('\r') {
        return true;
    }
    if fixed {
        return false;
    }
    let mut rest = pattern.as_bytes();
    while let Some(i) = memchr::memchr(b'\\', rest) {
        rest = &rest[i + 1..];
        match rest {
            [b'r', ..] | [b'x', b'0', b'd' | b'D', ..] => return true,
            [_, tail @ ..] => rest = tail,
            [] => break,
        }
    }
    false
}

fn trim_crlf_bytes(mut s: &[u8]) -> &[u8] {
    while s.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        s = &s[..s.len() - 1];
    }
    s
}

/// Splits a line handed over by the searcher into its text and the terminator to print.
/// With `keep_eol` exactly one terminator is cut off and returned as found (`"\r\n"` or
/// `"\n"`), so the line is reprinted byte for byte; a final line without one gets `"\n"`.
/// Otherwise every trailing CR/LF is dropped and the line ends in `"\n"`.
fn split_sunk_line(raw: &[u8], keep_eol: bool) -> (&[u8], &'static str) {
    if !keep_eol {
        return (trim_crlf_bytes(raw), "\n");
    }
    if let Some(body) = raw.strip_suffix(b"\r\n") {
        (body, "\r\n")
    } else {
        (raw.strip_suffix(b"\n").unwrap_or(raw), "\n")
    }
}

impl SearchSink<'_> {
    /// Prints a `-U` match, which can span lines, one line at a time.
    fn print_block(&mut self, mat: &SinkMatch<'_>) {
        let block = mat.bytes();
        let mut lines: Vec<(usize, &[u8])> = Vec::new();
        if self.only_matching {
            let _ = self.matcher.find_iter(block, |m| {
                let before = block[..m.start()].iter().filter(|b| **b == b'\n').count();
                let parts = block[m].split(|b| *b == b'\n').enumerate();
                // Like ripgrep, a matched newline alone prints nothing.
                lines.extend(parts.filter(|(_, part)| !part.is_empty()).map(|(i, part)| (before + i, part)));
                true
            });
        } else {
            lines.extend(mat.lines().enumerate());
        }
        let first = mat.line_number().unwrap_or(0);
        for (i, line) in lines {
            let text = String::from_utf8_lossy(trim_crlf_bytes(line));
            let number = first + i as u64;
            let _ = match (self.prefix_name, self.line_nums) {
                (Some(p), true) => writeln!(self.out, "{p}:{number}:{text}"),
                (Some(p), false) => writeln!(self.out, "{p}:{text}"),
                (None, true) => writeln!(self.out, "{number}:{text}"),
                (None, false) => writeln!(self.out, "{text}"),
            };
        }
    }

    fn hits(&self, line: &[u8]) -> u64 {
        let mut hits = 0;
        let _ = self.matcher.find_iter(line, |_| {
            hits += 1;
            true
        });
        hits
    }
}

impl Sink for SearchSink<'_> {
    type Error = io::Error;

    fn matched(
        &mut self,
        searcher: &grep_searcher::Searcher,
        mat: &SinkMatch<'_>,
    ) -> Result<bool, Self::Error> {
        if self.abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Ok(false);
        }
        self.count += 1;
        if let Some(flag) = self.found_any {
            flag.store(true, Ordering::Relaxed);
        }
        if self.quiet || self.files_with_matches {
            return Ok(false);
        }
        if searcher.multi_line_with_matcher(self.matcher) {
            self.print_block(mat);
            return Ok(true);
        }
        let match_line = || {
            if self.matcher.line_terminator() == Some(grep_matcher::LineTerminator::byte(b'\n')) {
                mat.bytes().strip_suffix(b"\n").unwrap_or(mat.bytes())
            } else {
                trim_crlf_bytes(mat.bytes())
            }
        };
        if self.count_only {
            if self.line_output.count_matches && !self.invert_match {
                self.count += self.hits(match_line()).saturating_sub(1);
            }
            return Ok(true);
        }
        if self.only_matching && self.invert_match && self.line_output.gnu {
            return Ok(true);
        }
        let lnum = mat.line_number().unwrap_or(0);
        let max_columns = self.line_output.max_columns;
        if self.only_matching && !self.invert_match {
            let line_bytes = match_line();
            let mut pieces: Vec<std::borrow::Cow<'_, [u8]>> = Vec::new();
            if let Some(text) = self.line_output.replace {
                let mut caps = self.matcher.new_captures().map_err(io::Error::other)?;
                let _ = self.matcher.captures_iter(line_bytes, &mut caps, |caps| {
                    let mut piece = Vec::new();
                    let index = |name: &str| self.matcher.capture_index(name);
                    caps.interpolate(index, line_bytes, text.as_bytes(), &mut piece);
                    pieces.push(piece.into());
                    true
                });
            } else {
                let _ = self.matcher.find_iter(line_bytes, |m| {
                    if !(m.is_empty() && self.line_output.gnu) {
                        pieces.push(line_bytes[m.start()..m.end()].into());
                    }
                    true
                });
            }
            for piece in pieces {
                // Under `-o` the limit applies to each printed match, not to the whole line.
                let snip = if max_columns.is_some_and(|max| piece.len() > max) {
                    std::borrow::Cow::Borrowed(OMITTED_MATCHING_LINE)
                } else {
                    String::from_utf8_lossy(&piece)
                };
                let _ = match (self.prefix_name, self.line_nums) {
                    (Some(p), true) => writeln!(self.out, "{p}:{lnum}:{snip}"),
                    (Some(p), false) => writeln!(self.out, "{p}:{snip}"),
                    (None, true) => writeln!(self.out, "{lnum}:{snip}"),
                    (None, false) => writeln!(self.out, "{snip}"),
                };
            }
        } else {
            let (source, mut eol) = if self.line_output.replace.is_some()
                && !self.invert_match
                && self.matcher.line_terminator() == Some(grep_matcher::LineTerminator::byte(b'\n'))
            {
                (match_line(), "\n")
            } else {
                split_sunk_line(mat.bytes(), self.line_output.keep_eol)
            };
            let ending = mat.bytes().len() - source.len();
            let mut replaced = Vec::new();
            let line_bytes = match self.line_output.replace {
                Some(text) if !self.invert_match => {
                    let mut caps = self.matcher.new_captures().map_err(io::Error::other)?;
                    let index = |name: &str| self.matcher.capture_index(name);
                    let _ = self.matcher.replace_with_captures(
                        source,
                        &mut caps,
                        &mut replaced,
                        |caps, out| {
                            caps.interpolate(index, source, text.as_bytes(), out);
                            true
                        },
                    );
                    replaced.as_slice()
                }
                _ => source,
            };
            let text = if max_columns.is_some_and(|max| line_bytes.len() + ending > max) {
                eol = "\n";
                // Same wording as ripgrep, which only counts the matches when it replaces them.
                if self.invert_match || self.line_output.replace.is_none() {
                    std::borrow::Cow::Borrowed(OMITTED_MATCHING_LINE)
                } else {
                    let hits = self.hits(source);
                    std::borrow::Cow::Owned(format!("[Omitted long line with {hits} matches]"))
                }
            } else {
                String::from_utf8_lossy(line_bytes)
            };
            let _ = match (self.prefix_name, self.line_nums) {
                (Some(p), true) => write!(self.out, "{p}:{lnum}:{text}{eol}"),
                (Some(p), false) => write!(self.out, "{p}:{text}{eol}"),
                (None, true) => write!(self.out, "{lnum}:{text}{eol}"),
                (None, false) => write!(self.out, "{text}{eol}"),
            };
        }
        Ok(true)
    }

    fn context(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        ctx: &SinkContext<'_>,
    ) -> Result<bool, Self::Error> {
        if self.quiet || self.count_only || self.files_with_matches || self.only_matching {
            return Ok(true);
        }
        if !matches!(ctx.kind(), SinkContextKind::Before | SinkContextKind::After) {
            return Ok(true);
        }
        let (line_bytes, mut eol) = split_sunk_line(ctx.bytes(), self.line_output.keep_eol);
        let max_columns = self.line_output.max_columns;
        let text = if max_columns.is_some_and(|max| ctx.bytes().len() > max) {
            eol = "\n";
            std::borrow::Cow::Borrowed(OMITTED_CONTEXT_LINE)
        } else {
            String::from_utf8_lossy(line_bytes)
        };
        let lnum = ctx.line_number().unwrap_or(0);
        let _ = match (self.prefix_name, self.line_nums) {
            (Some(p), true) => write!(self.out, "{p}-{lnum}-{text}{eol}"),
            (Some(p), false) => write!(self.out, "{p}-{text}{eol}"),
            (None, true) => write!(self.out, "{lnum}-{text}{eol}"),
            (None, false) => write!(self.out, "{text}{eol}"),
        };
        Ok(true)
    }

    fn context_break(&mut self, _searcher: &grep_searcher::Searcher) -> Result<bool, Self::Error> {
        if !self.quiet
            && !self.count_only
            && !self.files_with_matches
            && (!self.only_matching || self.line_output.gnu)
            && !self.out.is_empty()
        {
            self.out.push_str("--\n");
        }
        Ok(true)
    }

    fn finish(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        finish: &SinkFinish,
    ) -> Result<(), Self::Error> {
        self.binary_offset = finish.binary_byte_offset();
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn search_slice_matches(
    searcher: &mut grep_searcher::Searcher,
    matcher: &grep_regex::RegexMatcher,
    buf: &[u8],
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    line_nums: bool,
    prefix_name: Option<&str>,
    line_output: LineOutput<'_>,
) -> Result<(u64, String, Option<u64>), String> {
    let mut out = String::new();
    let mut sink = SearchSink {
        matcher,
        prefix_name,
        invert_match,
        only_matching,
        quiet,
        count_only,
        files_with_matches,
        line_nums,
        out: &mut out,
        count: 0,
        found_any: None,
        abort_flag: None,
        binary_offset: None,
        line_output,
    };
    searcher
        .search_slice(matcher, buf, &mut sink)
        .map_err(|e| format!("search error: {e}"))?;
    let count = sink.count;
    let binary_offset = sink.binary_offset;
    Ok((count, out, binary_offset))
}

/// How far into `buf` the `nth` matching line ends; `None` when there are fewer, or when the
/// text is UTF-16, whose offsets the matcher does not see.
fn end_of_nth_match(
    matcher: &grep_regex::RegexMatcher,
    buf: &[u8],
    invert_match: bool,
    nth: u64,
) -> Option<u64> {
    struct Nth {
        left: u64,
        end: u64,
    }
    impl grep_searcher::Sink for Nth {
        type Error = io::Error;
        fn matched(
            &mut self,
            _: &grep_searcher::Searcher,
            line: &grep_searcher::SinkMatch<'_>,
        ) -> Result<bool, io::Error> {
            self.left -= 1;
            self.end = line.absolute_byte_offset() + line.bytes().len() as u64;
            Ok(self.left > 0)
        }
    }
    if nth == 0 {
        return Some(0);
    }
    if buf.starts_with(&[0xFF, 0xFE]) || buf.starts_with(&[0xFE, 0xFF]) {
        return None;
    }
    let bom = if buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let mut found = Nth { left: nth, end: 0 };
    build_searcher(
        matcher,
        BinaryDetection::none(),
        invert_match,
        0,
        0,
        None,
        None,
        false,
        false,
    )
    .search_slice(matcher, &buf[bom..], &mut found)
    .ok()?;
    (found.left == 0).then_some(found.end + bom as u64)
}

#[allow(clippy::too_many_arguments)]
fn build_searcher(
    matcher: &grep_regex::RegexMatcher,
    bin_det: BinaryDetection,
    invert_match: bool,
    before_ctx: usize,
    after_ctx: usize,
    max_count: Option<u64>,
    grep_encoding: Option<grep_searcher::Encoding>,
    bom_sniffing: bool,
    multiline: bool,
) -> grep_searcher::Searcher {
    let mut b = SearcherBuilder::new();
    b.binary_detection(bin_det)
        .line_terminator(
            matcher
                .line_terminator()
                .unwrap_or_else(grep_matcher::LineTerminator::crlf),
        )
        .line_number(true)
        .multi_line(multiline)
        .invert_match(invert_match)
        .before_context(before_ctx)
        .after_context(after_ctx)
        .max_matches(max_count)
        .bom_sniffing(bom_sniffing);
    if grep_encoding.is_some() {
        b.encoding(grep_encoding);
    }
    b.build()
}

fn format_count_line(display: &str, count: u64, show_prefix: bool) -> String {
    if show_prefix {
        format!("{display}:{count}\n")
    } else {
        format!("{count}\n")
    }
}

/// Translates a POSIX basic regular expression (GNU `grep` default syntax)
/// into the extended syntax the Rust regex engine speaks: in BRE, `\(`, `\)`,
/// `\{`, `\}`, `\|`, `\+`, `\?` are operators while the bare characters are
/// literals, so the two forms swap. Bracket expressions pass through
/// verbatim; POSIX classes inside them (`[:alpha:]`, `[=a=]`, `[.-.]`) are
/// copied whole so their `]` never closes the outer bracket early.
fn basic_regex_to_rust(pattern: &str) -> String {
    const OPERATORS: &str = "(){}+?|";

    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut i = 0usize;
    // `*` is literal at the start of a BRE (or of a group / alternative).
    let mut at_expr_start = true;
    while i < chars.len() {
        let ch = chars[i];
        match ch {
            '\\' => {
                i += 1;
                let Some(&escaped) = chars.get(i) else {
                    out.push_str("\\\\");
                    break;
                };
                i += 1;
                if !OPERATORS.contains(escaped) {
                    out.push('\\');
                }
                out.push(escaped);
                // Rust escapes like `\p{Greek}` / `\x{41}` carry braces that are
                // not interval quantifiers: copy their body verbatim.
                if matches!(escaped, 'p' | 'P' | 'x' | 'u' | 'U') && chars.get(i) == Some(&'{') {
                    while let Some(&c) = chars.get(i) {
                        out.push(c);
                        i += 1;
                        if c == '}' {
                            break;
                        }
                    }
                }
                at_expr_start = matches!(escaped, '(' | '|');
            }
            '[' => {
                out.push('[');
                i += 1;
                if chars.get(i) == Some(&'^') {
                    out.push('^');
                    i += 1;
                }
                // A leading `]` is a literal member of the class.
                if chars.get(i) == Some(&']') {
                    out.push(']');
                    i += 1;
                }
                while let Some(&c) = chars.get(i) {
                    if c == '[' && matches!(chars.get(i + 1), Some(':' | '=' | '.')) {
                        let delim = chars[i + 1];
                        let close = (i + 2..chars.len().saturating_sub(1))
                            .find(|&j| chars[j] == delim && chars[j + 1] == ']');
                        if let Some(end) = close {
                            out.extend(&chars[i..end + 2]);
                            i = end + 2;
                            continue;
                        }
                    }
                    if c == '\\' {
                        // Keep Rust escape semantics inside classes (`[\t\]]`).
                        out.push('\\');
                        i += 1;
                        if let Some(&n) = chars.get(i) {
                            out.push(n);
                            i += 1;
                        }
                        continue;
                    }
                    if c == '[' {
                        // A literal `[` inside a class must not open a nested set in Rust.
                        out.push_str("\\[");
                        i += 1;
                        continue;
                    }
                    out.push(c);
                    i += 1;
                    if c == ']' {
                        break;
                    }
                }
                at_expr_start = false;
            }
            '*' if at_expr_start => {
                out.push_str("\\*");
                i += 1;
                at_expr_start = false;
            }
            _ => {
                if OPERATORS.contains(ch) {
                    out.push('\\');
                }
                out.push(ch);
                i += 1;
                at_expr_start = ch == '^' && out.len() == 1;
            }
        }
    }
    out
}

/// Error text for a pattern the regex engine rejected. The usual cause is a literal string
/// that happens to contain regex metacharacters, so unless `-F` is already on the message
/// ends with the two ways out.
fn invalid_pattern_message(what: &str, err: &dyn std::fmt::Display, fixed_strings: bool) -> String {
    if fixed_strings {
        format!("{what}: {err}")
    } else {
        format!("{what}: {err}\n(hint: use -F for literal or escape regex metacharacters)")
    }
}

fn search_exit_code(found: bool, quiet: bool, had_error: bool) -> i32 {
    if had_error && !(quiet && found) {
        2
    } else {
        i32::from(!found)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaseMode {
    Sensitive,
    Insensitive,
    Smart,
}

impl CaseMode {
    fn apply(self, builder: &mut RegexMatcherBuilder) {
        match self {
            Self::Sensitive => {}
            Self::Insensitive => {
                builder.case_insensitive(true);
            }
            Self::Smart => {
                builder.case_smart(true);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn search_one_file(
    path: &Path,
    display: &str,
    preloaded_bytes: Option<Arc<Vec<u8>>>,
    is_explicit: bool,
    watched: bool,
    matcher: &grep_regex::RegexMatcher,
    active_searcher: &mut grep_searcher::Searcher,
    fallback_searcher: Option<&mut grep_searcher::Searcher>,
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    show_prefix: bool,
    line_nums: bool,
    text_mode: bool,
    encoding_mode: EncodingMode,
    fallback_enc: Option<&'static encoding_rs::Encoding>,
    found_any: &AtomicBool,
    abort_flag: &AtomicBool,
    emit_zero_counts: bool,
    line_output: LineOutput<'_>,
) -> Result<Option<String>, io::Error> {
    let mut file_out = String::new();
    let prefix_opt = if show_prefix { Some(display) } else { None };
    // GNU `grep -c` prints `0` / `file:0` for files without matches; `rg -c`
    // omits them. `-l` and `-q` take precedence over `-c`.
    let zero_count_line = || -> Option<String> {
        (emit_zero_counts && count_only && !files_with_matches && !quiet)
            .then(|| format_count_line(display, 0, show_prefix))
    };
    let mut sink = SearchSink {
        matcher,
        prefix_name: prefix_opt,
        invert_match,
        only_matching,
        quiet,
        count_only,
        files_with_matches,
        line_nums,
        out: &mut file_out,
        count: 0,
        found_any: Some(found_any),
        abort_flag: Some(abort_flag),
        binary_offset: None,
        line_output,
    };

    let bytes_opt = if let Some(b) = preloaded_bytes {
        Some(b)
    } else if watched {
        match workspace_cache::global().read_or_probe_for_search(path, text_mode)? {
            SearchReadResult::SkipBinary => return Ok(None),
            SearchReadResult::Bytes(b) => Some(b),
            SearchReadResult::StreamFromDisk => None,
        }
    } else {
        None
    };

    if let Some(bytes) = bytes_opt {
        let use_fb = encoding_mode == EncodingMode::Auto
            && fallback_enc.is_some_and(|fb| {
                probe_needs_fallback(
                    &bytes[..bytes.len().min(FALLBACK_PROBE_BYTES)],
                    bytes.len() <= FALLBACK_PROBE_BYTES,
                    fb,
                    text_mode,
                )
            });
        let can_fast_reject = !is_explicit
            && !invert_match
            && !use_fb
            && !matches!(encoding_mode, EncodingMode::Explicit(_))
            && !bytes.starts_with(b"\xEF\xBB\xBF")
            && !(encoding_mode.bom_sniffing()
                && (bytes.starts_with(b"\xFF\xFE") || bytes.starts_with(b"\xFE\xFF")));
        if can_fast_reject && !matcher.is_match(&bytes).unwrap_or(true) {
            return Ok(zero_count_line());
        }
        let s = if use_fb {
            fallback_searcher.unwrap_or(active_searcher)
        } else {
            active_searcher
        };
        s.search_slice(matcher, &bytes, &mut sink)?;
    } else {
        let use_fb = encoding_mode == EncodingMode::Auto
            && fallback_enc.is_some_and(|fb| file_needs_fallback(path, fb, text_mode));
        let s = if use_fb {
            fallback_searcher.unwrap_or(active_searcher)
        } else {
            active_searcher
        };
        s.search_path(matcher, path, &mut sink)?;
    }

    let count = sink.count;
    let binary_offset = sink.binary_offset;
    if count == 0 {
        return Ok(zero_count_line());
    }
    if count > 0 {
        if files_with_matches {
            file_out = format!("{display}\n");
        } else if count_only {
            file_out = format_count_line(display, count, show_prefix);
        } else if !text_mode && is_explicit {
            if let Some(off) = binary_offset {
                file_out = if show_prefix {
                    format!("{display}: binary file matches (found \"\\0\" byte around offset {off})\n")
                } else {
                    format!("binary file matches (found \"\\0\" byte around offset {off})\n")
                };
            }
        }
        if !file_out.is_empty() {
            return Ok(Some(file_out));
        }
    }
    Ok(None)
}

/// Whether `rg` runs with `-U`, and an error for options that ripgrep applies to whole matches
/// instead of lines then. The real `rg` runs those.
pub(super) fn rg_multiline(parsed: &crate::args::ParsedArgs) -> Result<bool, String> {
    if parsed.last_of(&["multiline", "no_multiline"]) != Some("multiline") {
        return Ok(false);
    }
    for (id, flag) in [
        ("after_context", "-A"),
        ("before_context", "-B"),
        ("context", "-C"),
        ("count", "-c"),
        ("invert_match", "-v"),
        ("max_columns", "-M"),
        ("max_count", "-m"),
        ("replace", "--replace"),
    ] {
        if parsed.has(id) {
            return Err(format!("rg: unsupported flag combination -U and {flag}"));
        }
    }
    Ok(true)
}

pub(super) fn run_search_sync(
    is_rg: bool,
    args: &[String],
    cwd: &Path,
    has_stdin: bool,
    stdin: Option<&mut ShellPipeReader>,
    env: Option<&HashMap<OsString, OsString>>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), (i32, String)> {
    let stats = &ctx.stats;
    let cmd_name = if is_rg { "rg" } else { "grep" };
    let specs = if is_rg { RG_FLAGS } else { GREP_FLAGS };
    let parsed = PosixArgParser::parse(cmd_name, specs, args, ParseOptions::default())
        .map_err(|e| (2, e))?;

    let case_mode = match parsed.last_of(&["ignore_case", "case_sensitive", "smart_case"]) {
        Some("ignore_case") => CaseMode::Insensitive,
        Some("smart_case") => CaseMode::Smart,
        _ => CaseMode::Sensitive,
    };
    let fixed_strings = parsed.has("fixed_strings");
    // GNU `grep` defaults to POSIX basic regex syntax (`-G`); `-E`, `-F`,
    // and `rg` keep extended / literal syntax untouched.
    let basic_regexp = !is_rg && !fixed_strings && !parsed.has("extended_regexp");
    let word_regexp = parsed.has("word_regexp");
    let multiline = is_rg && rg_multiline(&parsed).map_err(|e| (2, e))?;
    let multiline_dotall = multiline
        && matches!(
            parsed.last_of(&["multiline_dotall", "no_multiline_dotall"]),
            Some("multiline_dotall")
        );
    let invert_match = parsed.has("invert_match");
    let show_line_numbers = match parsed.last_of(&["line_number", "no_line_number"]) {
        Some("line_number") => Some(true),
        Some("no_line_number") => Some(false),
        _ => None,
    };
    let files_with_matches = parsed.has("files_with_matches");
    let count_only = parsed.has("count");
    let per_pattern_counts = parsed.has("counts");
    let files_mode = parsed.has("files");
    let quiet = parsed.has("quiet");
    let no_messages = parsed.has("no_messages");
    let only_matching = parsed.has("only_matching");
    let line_regexp = parsed.has("line_regexp");
    let replace = parsed.last_str("replace").map(str::to_string);
    let line_output = LineOutput {
        replace: replace.as_deref(),
        // `-M 0` means "no limit", as in ripgrep.
        max_columns: parsed.last_usize("max_columns").filter(|&n| n > 0),
        keep_eol: !is_rg || replace.is_some(),
        count_matches: is_rg && only_matching,
        gnu: !is_rg,
    };
    let text_mode = parsed.last_of(&["text", "ignore_binary"]) == Some("text");
    let encoding_mode = if let Some(enc_name) = parsed.last_str("encoding") {
        resolve_encoding_mode(enc_name).map_err(|e| (2, format!("{cmd_name}: {e}")))?
    } else {
        EncodingMode::Auto
    };
    let hidden = if is_rg {
        parsed.has("hidden")
    } else {
        true
    };
    let no_ignore = if is_rg {
        parsed.has("no_ignore")
    } else {
        true
    };
    let force_heading = match parsed.last_of(&["with_filename", "no_filename"]) {
        Some("with_filename") => Some(true),
        Some("no_filename") => Some(false),
        _ => None,
    };
    let max_count = parsed.last_u64("max_count");
    let max_depth = parsed.last_usize("max_depth");
    // `-C` counts only for the side that `-A` or `-B` leaves open, in any order.
    let both = parsed.last_usize("context").unwrap_or(0);
    let before_ctx = parsed.last_usize("before_context").unwrap_or(both);
    let after_ctx = parsed.last_usize("after_context").unwrap_or(both);
    let mut globs: Vec<String> = parsed
        .strs("glob")
        .into_iter()
        .map(str::to_string)
        .collect();
    // GNU `grep --exclude-dir=GLOB` skips directories whose base name matches. As an override
    // glob it can only ever exclude (`!GLOB/`), so it never adds a whitelist of its own and a
    // `-g` whitelist next to it keeps working.
    for dir_glob in parsed.strs("exclude_dir") {
        let name = dir_glob.trim_end_matches(['/', '\\']);
        if !name.is_empty() {
            globs.push(format!("!{name}/"));
        }
    }
    // `--include` / `--exclude` are base-name rules with their own "last match wins" order,
    // which override globs cannot express: they are kept apart from `-g` on purpose.
    let mut name_rules: Vec<(bool, glob::Pattern)> = Vec::new();
    for (id, val) in parsed.occurrences() {
        let include = match id {
            "include" => true,
            "exclude" => false,
            _ => continue,
        };
        let ParsedValue::Str(raw) = val else { continue };
        let pat = glob::Pattern::new(raw)
            .map_err(|e| (2, format!("{cmd_name}: invalid --{id} glob '{raw}': {e}")))?;
        name_rules.push((include, pat));
    }
    let name_filter = (!name_rules.is_empty()).then_some(NameFilter { rules: name_rules });
    let mut type_names: Vec<String> = parsed
        .strs("type")
        .into_iter()
        .map(str::to_string)
        .collect();
    for t in parsed.strs("type_not") {
        type_names.push(format!("!{t}"));
    }
    let types = build_file_types(&parsed.strs("type_add"), &type_names)
        .map_err(|e| (2, format!("{cmd_name}: {e}")))?;
    let grep_recursive = !is_rg && parsed.has("recursive");
    let mut patterns: Vec<String> = parsed
        .strs("regexp")
        .into_iter()
        .map(str::to_string)
        .collect();
    let positional = parsed.into_positionals();

    let mut pos_iter = positional.into_iter();
    if !files_mode && patterns.is_empty() {
        let pat = pos_iter
            .next()
            .ok_or_else(|| (2, format!("{cmd_name}: missing search pattern")))?;
        patterns.push(pat);
    }
    let translated_patterns: Vec<String>;
    let matcher_patterns: &[String] = if basic_regexp {
        translated_patterns = patterns.iter().map(|p| basic_regex_to_rust(p)).collect();
        &translated_patterns
    } else {
        &patterns
    };
    let mut path_args: Vec<String> = pos_iter.collect();
    // GNU `grep -r PATTERN` searches the current folder and leaves its input alone.
    let has_stdin = has_stdin && !(grep_recursive && path_args.is_empty());
    // GNU `grep` answers in the order of its operands, ripgrep by name with its input at the end.
    let mut rank_of: HashMap<String, usize> = HashMap::new();
    if !is_rg {
        for (rank, operand) in path_args.iter().enumerate() {
            rank_of.entry(operand.clone()).or_insert(rank);
        }
    }
    // `-` is the standard input, wherever it stands among the files.
    let stdin_rank = match path_args.iter().position(|p| p == "-") {
        Some(0) => 0,
        Some(rank) if !is_rg => rank,
        _ => usize::MAX,
    };
    let operand_count = path_args.len();
    path_args.retain(|p| p != "-" || files_mode);
    let stdin_operand = path_args.len() < operand_count;
    let search_stdin = stdin_operand || (path_args.is_empty() && has_stdin);
    // `/dev/null` / `NUL` operands are virtual empty files: never resolved
    // against cwd/`--root` (which would report `No such file`) and never walked.
    let (null_operands, real_path_args): (Vec<String>, Vec<String>) = path_args
        .iter()
        .cloned()
        .partition(|p| is_null_device(p));

    let path_error_code = if is_rg { 2 } else { 1 };
    if files_mode {
        let roots: Vec<PathBuf> = if path_args.is_empty() {
            vec![ctx
                .resolve_path(cwd, ".", PathAccess::Read)
                .map_err(|m| (path_error_code, m))?]
        } else {
            path_args
                .iter()
                .map(|p| {
                    ctx.resolve_path(cwd, p, PathAccess::Read)
                        .map_err(|m| (path_error_code, m))
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        .into_iter()
        .map(|p| if p.is_dir() { canonicalize_clean(&p).unwrap_or(p) } else { p })
        .collect();
        return run_rg_files(
            &roots, &path_args, cwd, hidden, no_ignore, max_depth, &globs, &types, ctx,
        );
    }

    let roots: Vec<PathBuf> = if path_args.is_empty() && search_stdin {
        Vec::new()
    } else if path_args.is_empty() {
        vec![ctx
            .resolve_path(cwd, ".", PathAccess::Read)
            .map_err(|m| (path_error_code, m))?]
    } else {
        real_path_args
            .iter()
            .map(|p| {
                ctx.resolve_path(cwd, p, PathAccess::Read)
                    .map_err(|m| (path_error_code, m))
            })
            .collect::<Result<Vec<_>, _>>()?
    }
    .into_iter()
    .map(|p| if p.is_dir() { canonicalize_clean(&p).unwrap_or(p) } else { p })
    .collect();

    let fallback_enc = if encoding_mode == EncodingMode::Auto {
        fallback_encoding_from_env_map(env)
    } else {
        None
    };

    if per_pattern_counts {
        return run_rg_counts(
            cwd,
            &roots,
            &patterns,
            matcher_patterns,
            fixed_strings,
            case_mode,
            word_regexp,
            line_regexp,
            hidden,
            no_ignore,
            text_mode,
            encoding_mode,
            fallback_enc,
            no_messages,
            max_depth,
            &globs,
            &types,
            name_filter.as_ref(),
            search_stdin,
            stdin,
            ctx,
        );
    }

    let mut builder = RegexMatcherBuilder::new();
    builder.fixed_strings(fixed_strings);
    if multiline {
        // Multiline mode (`-U`/`--multiline`): leave `line_terminator` unset and
        // skip `crlf(true)` so `matcher.line_terminator()` stays `None` (required
        // by `grep-searcher` to activate multiline search) and `\s`/`[\s\S]` can
        // match across `\n` and `\r\n`.
        builder.dot_matches_new_line(multiline_dotall);
    } else if matcher_patterns
        .iter()
        .any(|p| pattern_mentions_cr(p, fixed_strings))
    {
        // CRLF mode removes CR from character classes without reporting an
        // error, so select LF up front for patterns such as [ \r].
        builder.line_terminator(Some(b'\n'));
    } else {
        builder.crlf(true);
    }
    // Enable `(?m)` so `^` and `$` match every line boundary rather than whole-buffer ends.
    builder.multi_line(true);
    case_mode.apply(&mut builder);
    if word_regexp {
        builder.word(true);
    }
    if line_regexp {
        // `-x`: each pattern must cover the whole line; with CRLF mode on, the line ends
        // before `\r\n` as well as before `\n`.
        builder.whole_line(true);
    }
    // Default to Windows line endings. If the expression explicitly matches CR,
    // the searcher and any second pass (-o, replacement) must leave it in the line.
    let matcher = builder
        .build_many(matcher_patterns)
        .or_else(|e| {
            if matches!(e.kind(), grep_regex::ErrorKind::NotAllowed(lit) if lit == "\r") {
                builder
                    .crlf(false)
                    .line_terminator(Some(b'\n'))
                    .build_many(matcher_patterns)
            } else {
                Err(e)
            }
        })
        .map_err(|e| {
            (
                2,
                invalid_pattern_message(&format!("{cmd_name}: invalid pattern"), &e, fixed_strings),
            )
        })?;

    let explicit_grep_enc = match encoding_mode {
        EncodingMode::Explicit(enc) => to_grep_encoding(enc),
        EncodingMode::Auto | EncodingMode::None => None,
    };
    let bom_sniffing = encoding_mode.bom_sniffing();

    // What the search of stdin printed, when files are searched as well.
    let mut stdin_result: Option<(u64, String)> = None;
    if search_stdin {
        let mut buf = Vec::new();
        let mut rewind = None;
        if let Some(stdin) = stdin.filter(|_| has_stdin) {
            if let ShellPipeReader::StdFile(file) = &*stdin {
                rewind = (&*file)
                    .stream_position()
                    .ok()
                    .map(|start| (file.try_clone(), start));
            }
            // `-m`, `-q` and `-l` need no more input once they have their matches.
            // A `-U` match can need lines that have not arrived yet, so that reads everything.
            let one_is_enough = !multiline && (quiet || files_with_matches);
            let wanted = match max_count {
                Some(max) if !one_is_enough || max == 0 => Some(max),
                _ => one_is_enough.then_some(1),
            };
            let settled = |data: &[u8], end_of_lines: usize| {
                let lines = &data[..end_of_lines];
                let wanted = wanted.filter(|_| encoding_mode == EncodingMode::Auto);
                // With another encoding to fall back on, only ASCII reads the same whatever follows.
                let as_read = super::text_ops::stands_alone(lines, text_mode)
                    && fallback_enc.is_none_or(|page| page.is_ascii_compatible() && data.is_ascii());
                let end = wanted.filter(|_| as_read).and_then(|wanted| {
                    end_of_nth_match(&matcher, lines, invert_match, wanted)
                });
                end.is_some_and(|end| {
                    let after = &lines[end as usize..];
                    one_is_enough || after_ctx == 0 || after.iter().filter(|b| **b == b'\n').count() >= after_ctx
                })
            };
            buf = super::text_ops::read_stdin_until(stdin, ctx, 0, wanted.map(|_| settled))
                .map_err(|e| (2, format!("{cmd_name}: stdin read error: {e}")))?;
        }
        let line_nums = show_line_numbers.unwrap_or(false);
        let bin_det = if text_mode {
            BinaryDetection::none()
        } else {
            BinaryDetection::convert(b'\x00')
        };
        let use_fb = encoding_mode == EncodingMode::Auto
            && fallback_enc.is_some_and(|fb| {
                probe_needs_fallback(
                    &buf[..buf.len().min(FALLBACK_PROBE_BYTES)],
                    buf.len() <= FALLBACK_PROBE_BYTES,
                    fb,
                    text_mode,
                )
            });
        let searcher_enc = if use_fb {
            fallback_enc.and_then(to_grep_encoding)
        } else {
            explicit_grep_enc.clone()
        };
        let mut searcher = build_searcher(
            &matcher,
            bin_det,
            invert_match,
            before_ctx,
            after_ctx,
            max_count,
            searcher_enc,
            if use_fb { false } else { bom_sniffing },
            multiline,
        );
        let label = if is_rg { "<stdin>" } else { "(standard input)" };
        let show_label = force_heading.unwrap_or(!path_args.is_empty());
        let (match_count, mut out, binary_offset) = search_slice_matches(
            &mut searcher,
            &matcher,
            &buf,
            invert_match,
            only_matching,
            quiet,
            count_only,
            files_with_matches,
            line_nums,
            show_label.then_some(label),
            line_output,
        )
        .map_err(|e| (2, format!("{cmd_name}: {e}")))?;
        // After the last line that `grep -m` wanted, the input belongs to the next command.
        if let (Some(max), Some((Ok(file), start))) = (max_count, rewind) {
            if !is_rg && !use_fb && !quiet && !files_with_matches {
                if let Some(used) = end_of_nth_match(&matcher, &buf, invert_match, max) {
                    let _ = (&file).seek(io::SeekFrom::Start(start + used));
                }
            }
        }
        if quiet && path_args.is_empty() {
            return Ok((if match_count > 0 { 0 } else { 1 }, String::new(), String::new()));
        }
        if files_with_matches && match_count > 0 {
            out = format!("{label}\n");
        } else if count_only {
            // ripgrep names no input without a match; GNU grep prints its zero.
            out = match (is_rg, match_count) {
                (true, 0) => String::new(),
                _ => format_count_line(label, match_count, show_label),
            };
        } else if !text_mode && match_count > 0 {
            if let Some(off) = binary_offset {
                out = format!("binary file matches (found \"\\0\" byte around offset {off})\n");
            }
        }
        if path_args.is_empty() {
            return Ok((if match_count > 0 { 0 } else { 1 }, out, String::new()));
        }
        stdin_result = Some((match_count, out));
    }

    if !is_rg && path_args.is_empty() && !grep_recursive {
        // GNU grep finds nothing in an empty input. The note helps when the path was forgotten.
        let out = if count_only { "0\n" } else { "" };
        let note = "grep: no input paths or stdin provided\n";
        return Ok((1, out.to_string(), note.to_string()));
    }

    let single_file = !stdin_operand
        && roots.len() + null_operands.len() == 1
        && roots.first().is_none_or(|r| r.is_file());
    let show_prefix = force_heading.unwrap_or(!single_file);
    let line_nums = show_line_numbers.unwrap_or(is_rg);

    let prefixes = OperandPrefixes::new(&roots, &real_path_args, !is_rg && files_with_matches);
    let walk_cfg = WalkConfig {
        roots: &roots,
        cwd,
        standard_filters: is_rg,
        hidden,
        no_ignore,
        max_depth,
        globs: &globs,
        types: &types,
        name_filter: name_filter.as_ref(),
    };
    let ov_base = WorkspaceWalk::override_base(&roots, cwd);
    let ov = WorkspaceWalk::compile_overrides(ov_base, &globs).map_err(|e| (2, e))?;

    // The rank of the operand, the printed name and the text of each file.
    let results: Mutex<Vec<(usize, String, String)>> = Mutex::new(Vec::new());
    let root_ranks: Vec<(&Path, usize)> = roots
        .iter()
        .zip(&real_path_args)
        .filter_map(|(root, operand)| Some((root.as_path(), *rank_of.get(operand)?)))
        .collect();
    let file_ranks: HashMap<&Path, usize> = root_ranks.iter().rev().copied().collect();
    let rank_of_path = |path: &Path| {
        file_ranks.get(path).copied().unwrap_or_else(|| {
            let root = root_ranks.iter().find(|(root, _)| path.starts_with(root));
            root.map_or(0, |(_, rank)| *rank)
        })
    };
    let search_errors: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let found_any = AtomicBool::new(stdin_result.as_ref().is_some_and(|(n, _)| *n > 0));
    let explicit_files: HashSet<PathBuf> = roots.iter().filter(|r| r.is_file()).cloned().collect();

    struct SearchWorkerState {
        local: Vec<(usize, String, String)>,
        local_errs: Vec<String>,
        walk_searcher: grep_searcher::Searcher,
        explicit_searcher: Option<grep_searcher::Searcher>,
        fallback_walk_searcher: Option<grep_searcher::Searcher>,
    }

    let ci_opt = match case_mode {
        CaseMode::Insensitive => Some(true),
        CaseMode::Sensitive => Some(false),
        CaseMode::Smart => None,
    };
    // The index must see the patterns the matcher runs (`grep`'s basic syntax is already
    // translated: `a\|b` alternates), and must not prune when files without a match still
    // print a line (`grep -c` -> `file:0`).
    let trigram_query = if !is_rg && count_only && !files_with_matches {
        TrigramQuery::All
    } else {
        TrigramQuery::from_patterns(
            matcher_patterns,
            fixed_strings,
            ci_opt,
            invert_match,
            text_mode,
            encoding_mode != EncodingMode::Auto,
        )
    };

    let visit_outcome = WorkspaceWalk::visit_entries_parallel_indexed(
        &walk_cfg,
        ctx,
        ov.as_ref(),
        !quiet,
        true,
        true,
        Some(&trigram_query),
        || {
            let walk_bin_det = if text_mode {
                BinaryDetection::none()
            } else {
                BinaryDetection::quit(b'\x00')
            };
            let walk_searcher = build_searcher(
                &matcher,
                walk_bin_det.clone(),
                invert_match,
                before_ctx,
                after_ctx,
                max_count,
                explicit_grep_enc.clone(),
                bom_sniffing,
                multiline,
            );
            let explicit_searcher = if !text_mode && !explicit_files.is_empty() {
                Some(build_searcher(
                    &matcher,
                    BinaryDetection::convert(b'\x00'),
                    invert_match,
                    before_ctx,
                    after_ctx,
                    max_count,
                    explicit_grep_enc.clone(),
                    bom_sniffing,
                    multiline,
                ))
            } else {
                None
            };
            let fallback_walk_searcher = if encoding_mode == EncodingMode::Auto {
                fallback_enc.and_then(to_grep_encoding).map(|ge| {
                    build_searcher(
                        &matcher,
                        walk_bin_det,
                        invert_match,
                        before_ctx,
                        after_ctx,
                        max_count,
                        Some(ge),
                        false,
                        multiline,
                    )
                })
            } else {
                None
            };
            SearchWorkerState {
                local: Vec::new(),
                local_errs: Vec::new(),
                walk_searcher,
                explicit_searcher,
                fallback_walk_searcher,
            }
        },
        |ws, entry, preloaded| {
            if quiet && found_any.load(Ordering::Relaxed) {
                return;
            }
            let is_explicit = explicit_files.contains(entry.abs_path);
            let active_searcher = if !text_mode && is_explicit {
                ws.explicit_searcher.as_mut().unwrap_or(&mut ws.walk_searcher)
            } else {
                &mut ws.walk_searcher
            };
            let display = prefixes.display(entry.abs_path, entry.multi_root_depth);
            let display = display.as_deref().unwrap_or(&entry.rel_path);
            match search_one_file(
                entry.abs_path,
                display,
                preloaded,
                is_explicit,
                entry.watched,
                &matcher,
                active_searcher,
                ws.fallback_walk_searcher.as_mut(),
                invert_match,
                only_matching,
                quiet,
                count_only,
                files_with_matches,
                show_prefix,
                line_nums,
                text_mode,
                encoding_mode,
                fallback_enc,
                &found_any,
                &stats.abort_flag,
                !is_rg,
                line_output,
            ) {
                Ok(Some(chunk)) => {
                    let rank = rank_of_path(entry.abs_path);
                    ws.local.push((rank, display.to_owned(), chunk));
                }
                Ok(None) => {}
                Err(err) => {
                    // GNU grep reports unreadable files too (exit 2 unless a
                    // match was found under `-q`).
                    ws.local_errs
                        .push(format!("{cmd_name}: {}: {err}\n", entry.rel_path));
                }
            }
        },
        |mut ws| {
            if !ws.local.is_empty() {
                if let Ok(mut g) = results.lock() {
                    g.append(&mut ws.local);
                }
            }
            if !ws.local_errs.is_empty() {
                if let Ok(mut g) = search_errors.lock() {
                    g.append(&mut ws.local_errs);
                }
            }
        },
    )
    .map_err(|e| (2, e))?;

    if visit_outcome.aborted || stats.abort_flag.load(Ordering::Relaxed) {
        return Ok((124, String::new(), String::new()));
    }

    let mut err_out = String::new();
    let mut had_io_error = !visit_outcome.errors.is_empty();
    for e in visit_outcome.errors {
        if !no_messages {
            err_out.push_str(&format!("{cmd_name}: {e}\n"));
        }
    }
    if let Ok(g) = search_errors.lock() {
        if !g.is_empty() {
            had_io_error = true;
            if !no_messages {
                for e in g.iter() {
                    err_out.push_str(e);
                }
            }
        }
    }
    // Real I/O errors (missing file, unreadable path) exit 2 for both grep
    // and rg; `-q` with a match still exits 0.
    let code = search_exit_code(found_any.load(Ordering::Relaxed), quiet, had_io_error);
    if quiet {
        let err_out = if is_rg { err_out } else { String::new() };
        return Ok((code, String::new(), err_out));
    }

    let mut collected = results.into_inner().map_err(|_| (2, "lock poisoned".to_string()))?;
    // Null-device operands are empty files: only GNU `grep -c` reports them (`NUL:0`).
    if !is_rg && count_only && !files_with_matches {
        for raw in &null_operands {
            let rank = rank_of.get(raw).copied().unwrap_or(0);
            collected.push((rank, raw.clone(), format_count_line(raw, 0, show_prefix)));
        }
    }
    collected.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    if let Some((_, chunk)) = stdin_result {
        let at = collected.partition_point(|(rank, ..)| stdin_rank != 0 && *rank < stdin_rank);
        collected.insert(at, (stdin_rank, String::new(), chunk));
    }
    let shows_lines = !count_only && !files_with_matches;
    let between = match shows_lines && before_ctx + after_ctx > 0 {
        true => "--\n",
        false => "",
    };
    let total_len: usize = collected.iter().map(|(_, _, chunk)| chunk.len() + between.len()).sum();
    let mut out = String::with_capacity(total_len);
    for (_, _, chunk) in collected.iter().filter(|(_, _, chunk)| !chunk.is_empty()) {
        if !out.is_empty() {
            out.push_str(between);
        }
        out.push_str(chunk);
    }

    Ok((code, out, err_out))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn search_cached_tree(
    is_rg: bool,
    entries: &[CachedFileEntry],
    cwd: &Path,
    matcher: &grep_regex::RegexMatcher,
    types: &[String],
    globs: &[String],
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    show_prefix: bool,
    line_nums: bool,
    text_mode: bool,
    encoding_mode: EncodingMode,
    fallback_enc: Option<&'static encoding_rs::Encoding>,
    before_ctx: usize,
    after_ctx: usize,
    max_count: Option<u64>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), (i32, String)> {
    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
        return Ok((124, String::new(), String::new()));
    }
    if entries.is_empty() {
        return Ok((1, String::new(), String::new()));
    }
    let ov = WorkspaceWalk::compile_overrides(cwd, globs).map_err(|e| (2, e))?;
    const STEAL_CHUNK: usize = 16;
    let _permit = WalkPermit::acquire();
    let workers = _permit.threads().min(entries.len()).max(1);
    let next_idx = AtomicUsize::new(0);
    let found_any = AtomicBool::new(false);
    let shard_results = Mutex::new(Vec::<(String, String)>::new());
    let explicit_grep_enc = match encoding_mode {
        EncodingMode::Explicit(enc) => to_grep_encoding(enc),
        EncodingMode::Auto | EncodingMode::None => None,
    };
    let bom_sniffing = encoding_mode.bom_sniffing();
    let errors = Mutex::new(Vec::<String>::new());

    std::thread::scope(|s| {
        for _ in 0..workers {
            let found_any_ref = &found_any;
            let shard_results_ref = &shard_results;
            let explicit_grep_enc_worker = explicit_grep_enc.clone();
            let errors = &errors;
            let ov_ref = ov.as_ref();
            let next_ref = &next_idx;
            s.spawn(move || {
                let mut local = Vec::new();
                let bin_det = if text_mode {
                    BinaryDetection::none()
                } else {
                    BinaryDetection::quit(b'\x00')
                };
                let mut searcher = build_searcher(
                    matcher,
                    bin_det.clone(),
                    invert_match,
                    before_ctx,
                    after_ctx,
                    max_count,
                    explicit_grep_enc_worker,
                    bom_sniffing,
                    false,
                );
                let mut fallback_searcher = if encoding_mode == EncodingMode::Auto {
                    fallback_enc.and_then(to_grep_encoding).map(|ge| {
                        build_searcher(
                            matcher,
                            bin_det,
                            invert_match,
                            before_ctx,
                            after_ctx,
                            max_count,
                            Some(ge),
                            false,
                            false,
                        )
                    })
                } else {
                    None
                };
                loop {
                    let start = next_ref.fetch_add(STEAL_CHUNK, Ordering::Relaxed);
                    if start >= entries.len() {
                        break;
                    }
                    let end = (start + STEAL_CHUNK).min(entries.len());
                    for e in &entries[start..end] {
                        if ctx.stats.abort_flag.load(Ordering::Relaxed)
                            || (quiet && found_any_ref.load(Ordering::Relaxed))
                        {
                            break;
                        }
                        if !e.is_file {
                            continue;
                        }
                        if ctx.root.is_some()
                            && e.is_symlink
                            && ctx
                                .resolve_path(cwd, &e.abs_path.to_string_lossy(), PathAccess::Read)
                                .is_err()
                        {
                            continue;
                        }
                        if !matches_types(&e.ext_lower, types) {
                            continue;
                        }
                        if let Some(ov_r) = ov_ref {
                            if !WorkspaceWalk::override_allows(ov_r, &e.abs_path, e.is_dir) {
                                continue;
                            }
                        }
                        let display = format_path_display(cwd, &e.abs_path);
                        match search_one_file(
                            &e.abs_path,
                            &display,
                            None,
                            false,
                            true,
                            matcher,
                            &mut searcher,
                            fallback_searcher.as_mut(),
                            invert_match,
                            only_matching,
                            quiet,
                            count_only,
                            files_with_matches,
                            show_prefix,
                            line_nums,
                            text_mode,
                            encoding_mode,
                            fallback_enc,
                            found_any_ref,
                            &ctx.stats.abort_flag,
                            !is_rg,
                            LineOutput {
                                replace: None,
                                max_columns: None,
                                keep_eol: !is_rg,
                                count_matches: false,
                                gnu: !is_rg,
                            },
                        ) {
                            Ok(Some(chunk_out)) => local.push((display, chunk_out)),
                            Ok(None) => {}
                            Err(err) => {
                                if is_rg {
                                    if let Ok(mut errors) = errors.lock() {
                                        errors.push(format!("rg: {display}: {err}\n"));
                                    }
                                }
                            }
                        }
                    }
                    if ctx.stats.abort_flag.load(Ordering::Relaxed)
                        || (quiet && found_any_ref.load(Ordering::Relaxed))
                    {
                        break;
                    }
                }
                if !local.is_empty() {
                    if let Ok(mut g) = shard_results_ref.lock() {
                        g.extend(local);
                    }
                }
            });
        }
    });

    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
        return Ok((124, String::new(), String::new()));
    }
    let err_out = errors.into_inner().map_err(|_| (2, "lock poisoned".to_string()))?.concat();
    let code = search_exit_code(found_any.load(Ordering::Relaxed), quiet, !err_out.is_empty());
    if quiet {
        return Ok((code, String::new(), err_out));
    }
    let mut matched_pairs = shard_results.into_inner().unwrap_or_default();
    matched_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let total_len: usize = matched_pairs.iter().map(|(_, chunk)| chunk.len()).sum();
    let mut out = String::with_capacity(total_len);
    for (_, chunk) in matched_pairs {
        out.push_str(&chunk);
    }
    Ok((code, out, err_out))
}

#[allow(clippy::too_many_arguments)]
fn run_rg_counts(
    cwd: &Path,
    roots: &[PathBuf],
    patterns: &[String],
    matcher_patterns: &[String],
    fixed_strings: bool,
    case_mode: CaseMode,
    word_regexp: bool,
    line_regexp: bool,
    hidden: bool,
    no_ignore: bool,
    text_mode: bool,
    encoding_mode: EncodingMode,
    fallback_enc: Option<&'static encoding_rs::Encoding>,
    no_messages: bool,
    max_depth: Option<usize>,
    globs: &[String],
    types: &FileTypes,
    name_filter: Option<&NameFilter>,
    has_stdin: bool,
    stdin: Option<&mut ShellPipeReader>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), (i32, String)> {
    let mut counts = vec![0usize; patterns.len()];
    let all_lower = !patterns.iter().any(|p| p.chars().any(|c| c.is_uppercase()));
    let all_has_upper = patterns.iter().all(|p| p.chars().any(|c| c.is_uppercase()));
    let ac_ci = match case_mode {
        CaseMode::Insensitive => Some(true),
        CaseMode::Smart => {
            if all_lower {
                Some(true)
            } else if all_has_upper {
                Some(false)
            } else {
                None
            }
        }
        CaseMode::Sensitive => Some(false),
    };
    let all_ascii = patterns.iter().all(|p| p.is_ascii());
    // The Aho-Corasick fast path counts substring hits, so `-w` and `-x` (which constrain what
    // surrounds the hit) go through the regex matchers instead.
    let use_ac = fixed_strings
        && !word_regexp
        && !line_regexp
        && ac_ci.is_some()
        && (ac_ci == Some(false) || all_ascii);
    let ac = if use_ac {
        let ci = ac_ci.unwrap();
        Some(
            AhoCorasick::builder()
                .ascii_case_insensitive(ci)
                .build(patterns)
                .map_err(|e| (2, format!("rg: {e}")))?,
        )
    } else {
        None
    };
    let matchers: Vec<grep_regex::RegexMatcher> = if ac.is_none() {
        patterns
            .iter()
            .zip(matcher_patterns)
            .map(|(original, pattern)| {
                let mut b = RegexMatcherBuilder::new();
                b.fixed_strings(fixed_strings);
                case_mode.apply(&mut b);
                if word_regexp {
                    b.word(true);
                }
                if line_regexp {
                    b.whole_line(true);
                }
                b.build(pattern).map_err(|e| {
                    let what = format!("rg: invalid pattern '{original}'");
                    (2, invalid_pattern_message(&what, &e, fixed_strings))
                })
            })
            .collect::<Result<Vec<_>, _>>()?
    } else {
        Vec::new()
    };

    let count_line = |raw_line: &[u8], acc: &mut [usize], seen: &mut [bool]| {
        let line = trim_crlf_bytes(raw_line);
        if let Some(ref automaton) = ac {
            seen.fill(false);
            for m in automaton.find_overlapping_iter(line) {
                let pid = m.pattern().as_usize();
                if !seen[pid] {
                    seen[pid] = true;
                    acc[pid] += 1;
                }
            }
        } else {
            for (idx, rm) in matchers.iter().enumerate() {
                if rm.is_match(line).unwrap_or(false) {
                    acc[idx] += 1;
                }
            }
        }
    };

    let mut err_out = String::new();
    if roots.is_empty() && has_stdin {
        if let Some(stdin) = stdin {
            let mut seen = vec![false; patterns.len()];
            for_each_decoded_line(
                PipeReaderAdapter(stdin.clone()),
                encoding_mode,
                fallback_enc,
                text_mode,
                |line| count_line(line, &mut counts, &mut seen),
            )
            .map_err(|e| (2, format!("rg: {e}")))?;
        }
    } else if !roots.is_empty() {
        let walk_cfg = WalkConfig {
            roots,
            cwd,
            standard_filters: true,
            hidden,
            no_ignore,
            max_depth,
            globs,
            types,
            name_filter,
        };
        let ov_base = WorkspaceWalk::override_base(roots, cwd);
        let ov = WorkspaceWalk::compile_overrides(ov_base, globs).map_err(|e| (2, e))?;
        let total_acc = Mutex::new(vec![0usize; patterns.len()]);
        let read_errors = Mutex::new(Vec::<String>::new());
        let n_pats = patterns.len();

        struct CountsWorkerState {
            local: Vec<usize>,
            seen: Vec<bool>,
            local_errs: Vec<String>,
        }

        let ci_opt = match case_mode {
            CaseMode::Insensitive => Some(true),
            CaseMode::Sensitive => Some(false),
            CaseMode::Smart => None,
        };
        let trigram_query = TrigramQuery::from_patterns(
            matcher_patterns,
            fixed_strings,
            ci_opt,
            false,
            text_mode,
            encoding_mode != EncodingMode::Auto,
        );

        let visit_outcome = WorkspaceWalk::visit_entries_parallel_indexed(
            &walk_cfg,
            ctx,
            ov.as_ref(),
            true,
            true,
            true,
            Some(&trigram_query),
            || CountsWorkerState {
                local: vec![0usize; n_pats],
                seen: vec![false; n_pats],
                local_errs: Vec::new(),
            },
            |ws, entry, preloaded| {
                let bytes_res = if let Some(b) = preloaded {
                    Ok(SearchReadResult::Bytes(b))
                } else if entry.watched {
                    workspace_cache::global().read_or_probe_for_search(entry.abs_path, text_mode)
                } else {
                    Ok(SearchReadResult::StreamFromDisk)
                };
                let res = match bytes_res {
                    Ok(SearchReadResult::SkipBinary) => Ok(()),
                    Ok(SearchReadResult::Bytes(bytes)) => {
                        for_each_decoded_slice_line(
                            &bytes,
                            encoding_mode,
                            fallback_enc,
                            text_mode,
                            |line| count_line(line, &mut ws.local, &mut ws.seen),
                        );
                        Ok(())
                    }
                    Ok(SearchReadResult::StreamFromDisk) => File::open(entry.abs_path).and_then(|file| {
                        for_each_decoded_line(
                            file,
                            encoding_mode,
                            fallback_enc,
                            text_mode,
                            |line| count_line(line, &mut ws.local, &mut ws.seen),
                        )
                    }),
                    Err(err) => Err(err),
                };
                if let Err(err) = res {
                    ws.local_errs
                        .push(format!("rg: {}: {err}\n", entry.rel_path));
                }
            },
            |mut ws| {
                if let Ok(mut g) = total_acc.lock() {
                    for (dst, src) in g.iter_mut().zip(ws.local.iter()) {
                        *dst += *src;
                    }
                }
                if !ws.local_errs.is_empty() {
                    if let Ok(mut g) = read_errors.lock() {
                        g.append(&mut ws.local_errs);
                    }
                }
            },
        )
        .map_err(|e| (2, e))?;

        if visit_outcome.aborted || ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return Ok((124, String::new(), String::new()));
        }
        counts = total_acc.into_inner().unwrap_or(counts);
        let mut had_io_error = !visit_outcome.errors.is_empty();
        for e in visit_outcome.errors {
            if !no_messages {
                err_out.push_str(&format!("rg: {e}\n"));
            }
        }
        let errs = read_errors.into_inner().unwrap_or_default();
        if !errs.is_empty() {
            had_io_error = true;
            if !no_messages {
                for e in errs {
                    err_out.push_str(&e);
                }
            }
        }
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return Ok((124, String::new(), String::new()));
        }

        let mut out = String::new();
        let any = counts.iter().any(|&c| c > 0);
        for (pat, c) in patterns.iter().zip(counts.iter()) {
            out.push_str(&format!("{pat}\t{c}\n"));
        }
        return Ok((search_exit_code(any, false, had_io_error), out, err_out));
    }

    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
        return Ok((124, String::new(), String::new()));
    }

    let mut out = String::new();
    let any = counts.iter().any(|&c| c > 0);
    for (pat, c) in patterns.iter().zip(counts.iter()) {
        out.push_str(&format!("{pat}\t{c}\n"));
    }
    Ok((search_exit_code(any, false, !err_out.is_empty()), out, err_out))
}

#[allow(clippy::too_many_arguments)]
fn run_rg_files(
    roots: &[PathBuf],
    operands: &[String],
    cwd: &Path,
    hidden: bool,
    no_ignore: bool,
    max_depth: Option<usize>,
    globs: &[String],
    types: &FileTypes,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), (i32, String)> {
    let walk_cfg = WalkConfig {
        roots,
        cwd,
        standard_filters: true,
        hidden,
        no_ignore,
        max_depth,
        globs,
        types,
        name_filter: None,
    };
    let outcome = WorkspaceWalk::collect_files(&walk_cfg, ctx, true, true).map_err(|e| (2, e))?;
    if outcome.aborted {
        return Ok((124, String::new(), String::new()));
    }
    let mut err_out = String::new();
    for e in outcome.errors {
        err_out.push_str(&format!("rg: {e}\n"));
    }
    let prefixes = OperandPrefixes::new(roots, operands, false);
    let mut list: Vec<String> = outcome
        .files
        .into_iter()
        .map(|f| {
            prefixes
                .display(&f.abs_path, f.multi_root_depth)
                .unwrap_or(f.rel_path)
        })
        .collect();
    list.sort();
    emit_skipped_hint(&ctx.stats, outcome.skipped_ignored, "--hidden --no-ignore");
    let code = search_exit_code(!list.is_empty(), false, !err_out.is_empty());
    let mut out = list.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok((code, out, err_out))
}

// ============================================================================
// Shared date / age parser (`fd --changed-within`, `find -newermt`)
// ============================================================================

/// A calendar date and wall-clock time exactly as written, not yet tied to a time zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CivilTime {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Number of days in `month` (1-12) of `year`; 0 for a month that does not exist.
fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

impl CivilTime {
    /// Seconds since 1970-01-01T00:00:00 when the fields are read as UTC (Howard Hinnant's
    /// days-from-civil algorithm; exact for every Gregorian date).
    fn unix_secs_as_utc(&self) -> i64 {
        let y = if self.month <= 2 {
            self.year - 1
        } else {
            self.year
        };
        let era = y.div_euclid(400);
        let year_of_era = y.rem_euclid(400);
        // March is month 0 of the shifted year, so the leap day comes last.
        let shifted_month = (i64::from(self.month) + 9) % 12;
        let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(self.day) - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        let days = era * 146_097 + day_of_era - 719_468;
        days * 86_400
            + i64::from(self.hour) * 3_600
            + i64::from(self.minute) * 60
            + i64::from(self.second)
    }

    /// Rejects dates and times that do not exist (`2023-02-29`, month 13, `24:00`). Years are
    /// limited to 1601-9999, the range Windows file times and four-digit years share.
    fn validate(&self) -> Result<(), String> {
        let Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        } = *self;
        if !(1601..=9999).contains(&year) {
            return Err(format!("year {year} is outside 1601-9999"));
        }
        if !(1..=12).contains(&month) {
            return Err(format!("month {month:02} does not exist"));
        }
        if day == 0 || day > days_in_month(year, month) {
            return Err(format!("{year}-{month:02} has no day {day:02}"));
        }
        if hour > 23 || minute > 59 || second > 59 {
            return Err(format!(
                "{hour:02}:{minute:02}:{second:02} is not a time of day"
            ));
        }
        Ok(())
    }
}

/// Reads exactly `n` ASCII digits from the front of `s`.
fn take_digits(s: &str, n: usize) -> Option<(u32, &str)> {
    let head = s.get(..n)?;
    if !head.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((head.parse().ok()?, &s[n..]))
}

/// Parses a UTC offset written as `+HH:MM`, `-HH:MM`, `+HHMM` or `+HH` into seconds east of UTC.
fn parse_utc_offset(s: &str) -> Option<i64> {
    let (sign, body) = match s.as_bytes().first()? {
        b'+' => (1, &s[1..]),
        b'-' => (-1, &s[1..]),
        _ => return None,
    };
    let (hours, rest) = take_digits(body, 2)?;
    let rest = rest.strip_prefix(':').unwrap_or(rest);
    let minutes = if rest.is_empty() {
        0
    } else {
        let (minutes, tail) = take_digits(rest, 2)?;
        if !tail.is_empty() {
            return None;
        }
        minutes
    };
    // Real zones span UTC-12:00 to UTC+14:00.
    (hours <= 14 && minutes <= 59)
        .then(|| sign * (i64::from(hours) * 3_600 + i64::from(minutes) * 60))
}

/// Parses `YYYY-MM-DD`, optionally followed by `T` (or one space) and `HH:MM[:SS[.fraction]]`,
/// optionally followed by `Z` or a numeric UTC offset. Returns the validated fields and the
/// offset in seconds east of UTC; `None` means "local time". A fraction of a second is
/// accepted and dropped.
fn parse_civil_time(s: &str) -> Result<(CivilTime, Option<i64>), String> {
    let shape = || {
        format!(
            "invalid date '{s}' (expected YYYY-MM-DD, optionally followed by HH:MM[:SS] and Z or +HH:MM)"
        )
    };
    let (year, rest) = take_digits(s, 4).ok_or_else(shape)?;
    let rest = rest.strip_prefix('-').ok_or_else(shape)?;
    let (month, rest) = take_digits(rest, 2).ok_or_else(shape)?;
    let rest = rest.strip_prefix('-').ok_or_else(shape)?;
    let (day, mut rest) = take_digits(rest, 2).ok_or_else(shape)?;
    let (mut hour, mut minute, mut second) = (0, 0, 0);
    if let Some(time) = rest.strip_prefix(['T', 't', ' ']) {
        let (h, after) = take_digits(time, 2).ok_or_else(shape)?;
        let after = after.strip_prefix(':').ok_or_else(shape)?;
        let (m, mut after) = take_digits(after, 2).ok_or_else(shape)?;
        (hour, minute) = (h, m);
        if let Some(secs) = after.strip_prefix(':') {
            let (sec, tail) = take_digits(secs, 2).ok_or_else(shape)?;
            second = sec;
            after = tail;
            if let Some(fraction) = after.strip_prefix('.') {
                let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
                if digits == 0 {
                    return Err(shape());
                }
                after = &fraction[digits..];
            }
        }
        rest = after;
    }
    let offset = match rest {
        "" => None,
        "Z" | "z" => Some(0),
        other => Some(parse_utc_offset(other).ok_or_else(shape)?),
    };
    let civil = CivilTime {
        year: i64::from(year),
        month,
        day,
        hour,
        minute,
        second,
    };
    civil
        .validate()
        .map_err(|why| format!("invalid date '{s}': {why}"))?;
    Ok((civil, offset))
}

/// Converts a local wall-clock time to Unix seconds through the active Windows time zone,
/// using the daylight-saving rule in force on that date. `None` when Windows rejects the
/// conversion or returns something that is not a date.
fn local_civil_to_unix_secs(local: &CivilTime) -> Option<i64> {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::Time::TzSpecificLocalTimeToSystemTime;

    let local_st = SYSTEMTIME {
        wYear: u16::try_from(local.year).ok()?,
        wMonth: u16::try_from(local.month).ok()?,
        wDayOfWeek: 0,
        wDay: u16::try_from(local.day).ok()?,
        wHour: u16::try_from(local.hour).ok()?,
        wMinute: u16::try_from(local.minute).ok()?,
        wSecond: u16::try_from(local.second).ok()?,
        wMilliseconds: 0,
    };
    // SAFETY: `SYSTEMTIME` is plain integers, so the all-zero value is valid; both pointers
    // reference live stack values for the whole call, and a null zone pointer selects the
    // currently active time zone.
    let mut utc_st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let converted =
        unsafe { TzSpecificLocalTimeToSystemTime(std::ptr::null(), &local_st, &mut utc_st) } != 0;
    if !converted {
        return None;
    }
    let utc = CivilTime {
        year: i64::from(utc_st.wYear),
        month: u32::from(utc_st.wMonth),
        day: u32::from(utc_st.wDay),
        hour: u32::from(utc_st.wHour),
        minute: u32::from(utc_st.wMinute),
        second: u32::from(utc_st.wSecond),
    };
    utc.validate().ok().map(|()| utc.unix_secs_as_utc())
}

fn system_time_from_unix_secs(secs: i64) -> Option<SystemTime> {
    let distance = Duration::from_secs(secs.unsigned_abs());
    if secs >= 0 {
        UNIX_EPOCH.checked_add(distance)
    } else {
        UNIX_EPOCH.checked_sub(distance)
    }
}

/// Seconds in one unit of an age such as `30m` or `2 hours`; `None` for an unknown unit.
/// Months and years use the fixed lengths `fd` uses (30.44 and 365.25 days); a capital `M`
/// is a month, a lowercase `m` a minute.
fn age_unit_secs(unit: &str) -> Option<u64> {
    if unit == "M" {
        return Some(2_630_016);
    }
    Some(match unit.to_ascii_lowercase().as_str() {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3_600,
        "d" | "day" | "days" => 86_400,
        "w" | "week" | "weeks" => 604_800,
        "month" | "months" => 2_630_016,
        "y" | "year" | "years" => 31_557_600,
        _ => return None,
    })
}

/// Parses an age such as `30m`, `2h`, `1w`, `2 days`, `1h 30m` or `2 hours ago` into
/// seconds. A trailing `ago` is optional and changes nothing: an age always counts back.
fn parse_age_secs(s: &str) -> Result<u64, String> {
    let split_tail = s
        .len()
        .checked_sub(3)
        .and_then(|cut| Some((s.get(..cut)?, s.get(cut..)?)));
    let body = match split_tail {
        Some((head, tail)) if tail.eq_ignore_ascii_case("ago") => head,
        _ => s,
    };
    let mut rest = body.trim();
    if rest.is_empty() {
        return Err("no amount given".to_string());
    }
    let mut total: u64 = 0;
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return Err(format!("expected a number at '{rest}'"));
        }
        let count: u64 = rest[..digits]
            .parse()
            .map_err(|_| format!("'{}' is too large", &rest[..digits]))?;
        let after = rest[digits..].trim_start();
        let unit_len = after.bytes().take_while(u8::is_ascii_alphabetic).count();
        let unit = &after[..unit_len];
        let unit_secs = age_unit_secs(unit).ok_or_else(|| {
            if unit.is_empty() {
                format!(
                    "'{}' has no unit (s, m, h, d, w, month, y)",
                    &rest[..digits]
                )
            } else {
                format!("unknown unit '{unit}' (use s, m, h, d, w, month, y)")
            }
        })?;
        total = count
            .checked_mul(unit_secs)
            .and_then(|part| total.checked_add(part))
            .ok_or_else(|| "the amount is too large".to_string())?;
        rest = after[unit_len..].trim_start();
    }
    Ok(total)
}

/// Parses the one time argument shared by `fd --changed-within` (alias `--change-newer-than`)
/// and `find -newermt` into an absolute instant.
///
/// Accepted forms:
/// - an age counted back from `now`: `30m`, `2h`, `1w`, `2 days`, `1h 30m`, `2 hours ago`;
/// - a calendar date in local time: `2024-02-29` (local midnight), `2024-02-29 13:05:00`,
///   `2024-02-29T13:05`;
/// - the same with an explicit zone: `2024-02-29T13:05:00Z`, `2024-02-29T13:05:00+02:00`;
/// - `@<unix seconds>`.
///
/// Dates are validated (leap years, month lengths, time of day) and every step uses checked
/// arithmetic, so an impossible or absurdly large value is an error, never a wrapped instant.
fn parse_time_spec(raw: &str, now: SystemTime) -> Result<SystemTime, String> {
    let s = raw.trim();
    let out_of_range = || format!("time '{raw}' is out of range");
    if let Some(unix) = s.strip_prefix('@') {
        let secs: i64 = unix
            .parse()
            .map_err(|_| format!("invalid time '{raw}' (expected @<unix seconds>)"))?;
        return system_time_from_unix_secs(secs).ok_or_else(out_of_range);
    }
    let bytes = s.as_bytes();
    let dated = bytes.len() > 4 && bytes[4] == b'-' && bytes[..4].iter().all(u8::is_ascii_digit);
    if dated {
        let (civil, offset) = parse_civil_time(s)?;
        let secs = match offset {
            Some(east_of_utc) => civil.unix_secs_as_utc() - east_of_utc,
            None => local_civil_to_unix_secs(&civil)
                .ok_or_else(|| format!("cannot convert local time '{raw}' to UTC"))?,
        };
        return system_time_from_unix_secs(secs).ok_or_else(out_of_range);
    }
    let age = parse_age_secs(s).map_err(|why| {
        format!(
            "invalid time '{raw}': {why} (expected an age such as 30m, 2h or '2 days ago', \
             or a date such as 2024-02-29, '2024-02-29 13:05:00' or 2024-02-29T13:05:00Z)"
        )
    })?;
    now.checked_sub(Duration::from_secs(age))
        .ok_or_else(out_of_range)
}

// ============================================================================
// Built-in: `fd` and `find`
// ============================================================================

pub(super) const FD_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("unrestricted", Some('u'), Some("unrestricted")),
    FlagSpec::flag("hidden", Some('H'), Some("hidden")),
    FlagSpec::flag("no_ignore", Some('I'), Some("no-ignore")),
    FlagSpec::flag("ignore_case", Some('i'), Some("ignore-case")),
    FlagSpec::flag("case_sensitive", Some('s'), Some("case-sensitive")),
    FlagSpec::flag("fixed_strings", Some('F'), Some("fixed-strings")),
    FlagSpec::flag("glob", Some('g'), Some("glob")),
    FlagSpec::flag("full_path", Some('p'), Some("full-path")),
    FlagSpec::flag("absolute_path", Some('a'), Some("absolute-path")),
    FlagSpec::flag("print0", Some('0'), Some("print0")),
    FlagSpec::opt_str("color", None, Some("color")),
    FlagSpec::str("extension", Some('e'), Some("extension")),
    FlagSpec::str("type", Some('t'), Some("type")),
    FlagSpec::usize_range("max_depth", Some('d'), Some("max-depth"), 0, usize::MAX),
    FlagSpec::usize_range("max_results", None, Some("max-results"), 1, usize::MAX),
    FlagSpec::flag("max_one", Some('1'), None),
    FlagSpec::str("exclude", Some('E'), Some("exclude")),
    FlagSpec::str("changed_within", None, Some("changed-within"))
        .with_aliases(&["change-newer-than", "newer"]),
    FlagSpec::usize_range("threads", Some('j'), Some("threads"), 1, usize::MAX),
    FlagSpec::usize_range("batch_size", None, Some("batch-size"), 0, usize::MAX),
    FlagSpec::opt_str("strip_cwd_prefix", None, Some("strip-cwd-prefix")),
];

/// One piece of an argument of `fd -x` / `-X`: fixed text or a part of the found path.
#[derive(Clone, Debug, PartialEq, Eq)]
enum FdToken {
    Text(String),
    /// `{}`
    Path,
    /// `{/}`
    Name,
    /// `{//}`
    Parent,
    /// `{.}`
    PathNoExt,
    /// `{/.}`
    NameNoExt,
}

/// `{{` and `}}` first, then the placeholders in the order of [`fd_template`].
const FD_PLACEHOLDERS: [&str; 7] = ["{{", "}}", "{}", "{/}", "{//}", "{.}", "{/.}"];

/// Splits one argument the way `fd` does: `{{` and `}}` stand for a single brace, and a
/// placeholder followed by one more `}` is text.
fn fd_template(finder: &AhoCorasick, arg: &str) -> Vec<FdToken> {
    let mut tokens = Vec::new();
    let mut text = String::new();
    let mut rest = arg;
    while let Some(m) = finder.find(rest) {
        let id = m.pattern().as_usize();
        let after = &rest[m.end()..];
        if id < 2 {
            text.push_str(&rest[..=m.start()]);
            rest = after;
        } else if let Some(after_brace) = after.strip_prefix('}') {
            text.push_str(&rest[..m.end()]);
            rest = after_brace;
        } else {
            text.push_str(&rest[..m.start()]);
            if !text.is_empty() {
                tokens.push(FdToken::Text(std::mem::take(&mut text)));
            }
            tokens.push(match id {
                2 => FdToken::Path,
                3 => FdToken::Name,
                4 => FdToken::Parent,
                5 => FdToken::PathNoExt,
                _ => FdToken::NameNoExt,
            });
            rest = after;
        }
    }
    text.push_str(rest);
    if !text.is_empty() || tokens.is_empty() {
        tokens.push(FdToken::Text(text));
    }
    tokens
}

fn has_fd_placeholder(arg: &[FdToken]) -> bool {
    arg.iter().any(|t| !matches!(t, FdToken::Text(_)))
}

fn fill_fd_template(arg: &[FdToken], path: &str) -> String {
    let as_path = Path::new(path);
    let name: std::borrow::Cow<str> = as_path
        .file_name()
        .map_or(path.into(), |n| n.to_string_lossy());
    let stem: std::borrow::Cow<str> = as_path
        .file_stem()
        .map_or(path.into(), |n| n.to_string_lossy());
    let parent: std::borrow::Cow<str> = match as_path.parent() {
        None => path.into(),
        Some(p) if p.as_os_str().is_empty() => ".".into(),
        Some(p) => p.to_string_lossy(),
    };
    let mut out = String::new();
    for token in arg {
        match token {
            FdToken::Text(text) => out.push_str(text),
            FdToken::Path => out.push_str(path),
            FdToken::Name => out.push_str(&name),
            FdToken::Parent => out.push_str(&parent),
            FdToken::NameNoExt => out.push_str(&stem),
            // As in `fd`, this form loses a leading `./`.
            FdToken::PathNoExt => {
                let joined = format!("{}/{stem}", parent.trim_end_matches('/'));
                out.push_str(joined.strip_prefix("./").unwrap_or(&joined));
            }
        }
    }
    out
}

/// A command given with `-x` or `-X`, and which of the two it was.
struct FdCommandWords {
    batch: bool,
    words: Vec<String>,
}

/// Separates fd's own arguments from the commands after `-x` / `-X`. A command takes all words
/// up to a `;` or the end, also those that start with `-`.
fn split_fd_commands(
    args: &[String],
) -> Result<(std::borrow::Cow<'_, [String]>, Vec<FdCommandWords>), String> {
    if !args
        .iter()
        .any(|a| a.starts_with("--exec") || (a.starts_with('-') && a.contains(['x', 'X'])))
    {
        return Ok((args.into(), Vec::new()));
    }
    let takes_value = |f: &FlagSpec| !matches!(f.arg_type, ArgType::Flag | ArgType::OptStr);
    let mut own = Vec::new();
    let mut commands = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        i += 1;
        if arg == "--" {
            own.extend_from_slice(&args[i - 1..]);
            break;
        }
        // `(is it -X, the value attached to the flag)`
        let mut exec: Option<(bool, Option<&str>)> = None;
        let mut flags_before = "";
        let mut value_follows = false;
        if let Some(body) = arg.strip_prefix("--") {
            let (name, value) = match body.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (body, None),
            };
            match name {
                "exec" => exec = Some((false, value)),
                "exec-batch" => exec = Some((true, value)),
                _ => {
                    value_follows = value.is_none()
                        && FD_FLAGS.iter().any(|f| {
                            takes_value(f)
                                && (f.long == Some(name) || f.long_aliases.contains(&name))
                        });
                }
            }
        } else if let Some(cluster) = arg.strip_prefix('-') {
            for (at, ch) in cluster.char_indices() {
                let tail = &cluster[at + ch.len_utf8()..];
                if matches!(ch, 'x' | 'X') {
                    let value = (!tail.is_empty()).then(|| tail.strip_prefix('=').unwrap_or(tail));
                    exec = Some((ch == 'X', value));
                    flags_before = &cluster[..at];
                    break;
                }
                let Some(spec) = FD_FLAGS.iter().find(|f| f.short == Some(ch)) else {
                    break;
                };
                if takes_value(spec) {
                    value_follows = tail.is_empty();
                    break;
                }
            }
        }
        let Some((batch, attached)) = exec else {
            own.push(arg.to_string());
            if value_follows && i < args.len() {
                own.push(args[i].clone());
                i += 1;
            }
            continue;
        };
        if !flags_before.is_empty() {
            own.push(format!("-{flags_before}"));
        }
        let words = match attached {
            Some(word) => vec![word.to_string()],
            None => {
                let rest = &args[i..];
                let len = rest.iter().position(|a| a == ";").unwrap_or(rest.len());
                i += len + 1;
                rest[..len].to_vec()
            }
        };
        if words.is_empty() {
            let flag = if batch { "--exec-batch" } else { "--exec" };
            return Err(format!("'{flag}' needs a command"));
        }
        commands.push(FdCommandWords { batch, words });
    }
    Ok((own.into(), commands))
}

/// Literal command templates, before paths are substituted.
pub(super) fn fd_commands(args: &[String]) -> Vec<Vec<String>> {
    let Ok((_, commands)) = split_fd_commands(args) else {
        return Vec::new();
    };
    commands.into_iter().map(|c| c.words).collect()
}

/// A flag of `fd` itself that the built-in does not have. Flags of the commands after `-x` and
/// `-X` are not fd's.
pub(super) fn check_fd_unsupported_flag(args: &[String]) -> Option<String> {
    let (own, _) = split_fd_commands(args).ok()?;
    PosixArgParser::parse("fd", FD_FLAGS, &own, ParseOptions::default())
        .err()
        .filter(|e| e.contains("unsupported flag"))
}

/// The commands of one `fd` call, checked before the search starts.
struct FdExec {
    batch: bool,
    commands: Vec<Vec<Vec<FdToken>>>,
}

impl FdExec {
    fn new(given: Vec<FdCommandWords>) -> Result<Option<Self>, String> {
        let Some(batch) = given.first().map(|c| c.batch) else {
            return Ok(None);
        };
        if given.iter().any(|c| c.batch != batch) {
            return Err("'--exec' cannot be used with '--exec-batch'".to_string());
        }
        let finder = AhoCorasick::new(FD_PLACEHOLDERS).map_err(|e| e.to_string())?;
        let mut commands = Vec::new();
        for FdCommandWords { words, .. } in given {
            let mut command: Vec<_> = words.iter().map(|w| fd_template(&finder, w)).collect();
            let filled = command.iter().filter(|a| has_fd_placeholder(a)).count();
            if batch && filled > 1 {
                return Err("only one placeholder allowed for batch commands".to_string());
            }
            if batch && has_fd_placeholder(&command[0]) {
                return Err(
                    "first argument of exec-batch is expected to be a fixed executable".to_string(),
                );
            }
            if filled == 0 {
                command.push(vec![FdToken::Path]);
            }
            commands.push(command);
        }
        Ok(Some(Self { batch, commands }))
    }

    // Buffer each worker's output separately and replay it in path order. A
    // nested fd stays on its calling thread to preserve the dispatch depth limit.
    fn run(
        &self,
        paths: &[String],
        opts: &crate::args::ParsedArgs,
        errors: String,
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
        ctx: &ExecCtx,
    ) -> FindOutput {
        let batch_size = opts.last_usize("batch_size").unwrap_or(0);
        let run = |chunk: &[String], err| self.run_serial(chunk, batch_size, err, cwd, env, ctx);
        if self.batch || paths.len() < 2 || crate::builtins_text::nested_dispatch_depth() != 0 {
            return run(paths, errors);
        }
        let permit = WalkPermit::acquire();
        let workers = opts
            .last_usize("threads")
            .unwrap_or(usize::MAX)
            .min(permit.threads());
        if workers == 1 {
            return run(paths, errors);
        }
        std::thread::scope(|scope| {
            let mut chunks = paths.chunks(paths.len().div_ceil(workers));
            let first = chunks.next().unwrap();
            let handles: Vec<_> = chunks
                .map(|chunk| scope.spawn(move || run(chunk, String::new())))
                .collect();
            let mut found = run(first, errors);
            for thread in handles {
                let part = thread.join().expect("fd worker panicked");
                found.stdout.extend(part.stdout);
                found.stderr.extend(part.stderr);
                found.external |= part.external;
                found.code = found.code.max(part.code);
            }
            found
        })
    }

    fn run_serial(
        &self,
        paths: &[String],
        batch_size: usize,
        errors: String,
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
        ctx: &ExecCtx,
    ) -> FindOutput {
        let mut found = FindOutput {
            code: i32::from(!errors.is_empty()),
            stdout: Vec::new(),
            stderr: errors.into_bytes(),
            external: false,
        };
        // `None` once the run was cancelled, otherwise whether the command succeeded. Like `fd`,
        // the whole run ends with 1 when any command failed.
        let mut start = |argv: &[String]| -> Option<bool> {
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                found.code = 124;
                return None;
            }
            let out = crate::builtins_text::dispatch_nested_raw(
                "fd",
                &argv[0],
                &argv[1..],
                cwd,
                env,
                ctx,
                None,
            );
            found.external |= out.external;
            found.stdout.extend_from_slice(&out.stdout);
            found.stderr.extend_from_slice(&out.stderr);
            if out.exit_code != 0 {
                found.code = 1;
            }
            Some(out.exit_code == 0)
        };
        if self.batch {
            'batches: for command in &self.commands {
                for argv in fd_batches(command, paths, batch_size) {
                    if start(&argv).is_none() {
                        break 'batches;
                    }
                }
            }
        } else {
            'paths: for path in paths {
                for command in &self.commands {
                    let argv: Vec<_> = command.iter().map(|a| fill_fd_template(a, path)).collect();
                    match start(&argv) {
                        None => break 'paths,
                        // The other commands for this path are left out.
                        Some(false) => break,
                        Some(true) => {}
                    }
                }
            }
        }
        found
    }
}

/// The command lines of one `-X` command.
fn fd_batches(command: &[Vec<FdToken>], paths: &[String], batch_size: usize) -> Vec<Vec<String>> {
    const EXTERNAL_COMMAND_LINE: usize = 16_384;
    let slot = command.iter().position(|a| has_fd_placeholder(a));
    let slot = slot.unwrap_or(command.len());
    let fixed = |args: &[Vec<FdToken>]| -> Vec<String> {
        args.iter().map(|a| fill_fd_template(a, "")).collect()
    };
    let before = fixed(&command[..slot]);
    let after = fixed(command.get(slot + 1..).unwrap_or_default());
    // A built-in has no longest command line, so `fd -X wc -l` prints one total. These built-ins
    // hand their arguments on to another program.
    let all_at_once = super::exec::is_builtin_name(&before[0])
        && !matches!(before[0].as_str(), "env" | "time" | "xargs" | "find" | "fd")
        && super::exec::check_unsupported_flag_for_fallback(
            &before[0],
            &[&before[1..], &after[..]].concat(),
        )
        .is_none();
    let max_bytes = if all_at_once {
        usize::MAX
    } else {
        EXTERNAL_COMMAND_LINE
    };
    let max_count = if batch_size == 0 {
        usize::MAX
    } else {
        batch_size
    };
    let fixed_bytes: usize = before.iter().chain(&after).map(|a| a.len() + 3).sum();
    let mut batches = Vec::new();
    let mut argv = before.clone();
    let mut bytes = fixed_bytes;
    for path in paths {
        let arg = fill_fd_template(&command[slot], path);
        let count = argv.len() - before.len();
        if count > 0 && (count >= max_count || bytes.saturating_add(arg.len() + 3) > max_bytes) {
            argv.extend_from_slice(&after);
            batches.push(std::mem::replace(&mut argv, before.clone()));
            bytes = fixed_bytes;
        }
        bytes += arg.len() + 3;
        argv.push(arg);
    }
    if argv.len() > before.len() {
        argv.extend_from_slice(&after);
        batches.push(argv);
    }
    batches
}

pub(super) struct FdCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for FdCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                match run_fd_raw_sync(&args, &cwd, &env, &ctx) {
                    Ok(found) => {
                        if !found.stdout.is_empty() {
                            let _ = stdout.write_all(&found.stdout);
                        }
                        if !found.stderr.is_empty() {
                            let _ = stderr.write_all(&found.stderr);
                        }
                        found.code
                    }
                    Err(e) => {
                        let _ = stderr.write_line(&format!("fd: {e}"));
                        if e.starts_with("[blocked by --root") {
                            1
                        } else {
                            2
                        }
                    }
                }
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

/// Appends `note` to the run's footer hint, keeping whatever is already there.
fn append_footer_hint(stats: &ExecStats, note: &str) {
    let mut meta = stats.meta.lock();
    meta.hint = Some(match meta.hint.take() {
        Some(existing) if !existing.is_empty() => format!("{existing} · {note}"),
        _ => note.to_string(),
    });
}

/// True when a pattern the regex engine rejected reads like a shell glob (`*.rs`,
/// `src/**/*.ts`, `*.{ts,tsx}`).
fn looks_like_glob_pattern(pattern: &str) -> bool {
    pattern.contains(['*', '?', '[', '{'])
}

fn build_fd_glob(pattern: &str) -> Result<Override, String> {
    let mut ob = OverrideBuilder::new("");
    ob.add(&pattern.replace('\\', "/"))
        .map_err(|e| format!("invalid glob '{pattern}': {e}"))?;
    ob.build()
        .map_err(|e| format!("invalid glob '{pattern}': {e}"))
}

/// Text-only entry point for callers whose signature has no stderr channel (the
/// direct-dispatch table in `exec.rs`). Root and walk errors still decide the exit code; their
/// text is appended to the run's footer hint so it is never silently dropped. Callers that
/// can print stderr should call [`run_fd_full_sync`] instead.
#[cfg(test)]
pub(super) fn run_fd_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> Result<(i32, String), String> {
    let (code, out, err) = run_fd_full_sync(args, cwd, ctx)?;
    if !err.is_empty() {
        append_footer_hint(&ctx.stats, &err.trim_end().replace('\n', "; "));
    }
    Ok((code, out))
}

/// Runs `fd` without an environment and returns `(exit code, stdout, stderr)` as text.
#[cfg(test)]
pub(super) fn run_fd_full_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), String> {
    let found = run_fd_raw_sync(args, cwd, &HashMap::new(), ctx)?;
    let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
    Ok((found.code, text(found.stdout), text(found.stderr)))
}

/// Runs `fd`, with `-x` / `-X` also the commands for what it found.
///
/// A search path that does not exist is reported on stderr and the remaining paths are still
/// searched; an entry the walk could not read is reported the same way. Either makes the
/// exit code 1, and neither discards the matches that were found. `Err` is reserved for
/// requests that cannot run at all (bad flag, bad pattern, `--root` violation).
pub(super) fn run_fd_raw_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
) -> Result<FindOutput, String> {
    let (own_args, commands) = split_fd_commands(args)?;
    let exec = FdExec::new(commands)?;
    let parsed = PosixArgParser::parse("fd", FD_FLAGS, &own_args, ParseOptions::default())
        .map_err(|e| e.strip_prefix("fd: ").unwrap_or(&e).to_string())?;
    if parsed.has("batch_size") && !exec.as_ref().is_some_and(|e| e.batch) {
        return Err("'--batch-size' needs '--exec-batch'".to_string());
    }
    // Commands get `./name`, so that a name starting with `-` is not taken for an option.
    let keep_dot = match parsed.last_str("strip_cwd_prefix") {
        None | Some("auto") => exec.is_some(),
        Some("" | "always") => false,
        Some("never") => true,
        Some(other) => return Err(format!("invalid --strip-cwd-prefix '{other}'")),
    };
    if parsed.has("strip_cwd_prefix") && parsed.positionals().len() > 1 {
        return Err("'--strip-cwd-prefix' cannot be used with a search path".to_string());
    }

    let hidden = parsed.has("hidden") || parsed.has("unrestricted");
    let no_ignore = parsed.has("no_ignore") || parsed.has("unrestricted");
    let case_mode = match parsed.last_of(&["ignore_case", "case_sensitive"]) {
        Some("ignore_case") => CaseMode::Insensitive,
        Some("case_sensitive") => CaseMode::Sensitive,
        _ => CaseMode::Smart,
    };
    let fixed_strings = parsed.has("fixed_strings");
    let glob_mode = parsed.has("glob");
    let full_path = parsed.has("full_path");
    let absolute_path = parsed.has("absolute_path");
    let null_sep = parsed.has("print0");
    let max_depth = parsed.last_usize("max_depth");
    let max_results = match parsed.last_of(&["max_results", "max_one"]) {
        Some("max_results") => parsed.last_usize("max_results"),
        Some("max_one") => Some(1),
        _ => None,
    };
    let exts: Vec<String> = parsed
        .strs("extension")
        .into_iter()
        .map(|v| v.trim_start_matches('.').to_ascii_lowercase())
        .collect();
    let mut types = Vec::new();
    for v in parsed.strs("type") {
        let Some(c) = v.chars().next().filter(|c| matches!(c, 'f' | 'd' | 'l')) else {
            return Err(format!("invalid --type '{v}' (expected f, d, or l)"));
        };
        if v.len() > 1 {
            return Err(format!("invalid --type '{v}' (expected f, d, or l)"));
        }
        types.push(c);
    }
    let excludes: Vec<String> = parsed
        .strs("exclude")
        .into_iter()
        .map(|v| {
            let norm = v.replace('\\', "/");
            if norm.starts_with('!') {
                norm
            } else {
                format!("!{norm}")
            }
        })
        .collect();
    // `--changed-within` keeps entries modified at or after this instant.
    let changed_after: Option<SystemTime> = match parsed.last_str("changed_within") {
        Some(spec) => Some(parse_time_spec(spec, SystemTime::now())?),
        None => None,
    };
    let positional = parsed.positionals();

    // Every search path is checked up front. A `--root` violation stays fatal; a path that
    // simply does not exist is reported and the others are still searched.
    let mut err_out = String::new();
    let mut operands = Vec::new();
    let mut pattern_opt: Option<String> = None;
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut positional = positional.iter().cloned();
    match positional.next() {
        None => roots.push(ctx.resolve_path(cwd, ".", PathAccess::Read)?),
        Some(pat) => {
            let rest: Vec<String> = positional.collect();
            if rest.is_empty() {
                // A lone argument naming a directory is a search path, not a pattern. With a
                // command it stays the pattern it is in `fd`: `fd build -X rm -r` must not
                // remove what is inside `build` instead.
                match ctx.resolve_path(cwd, &pat, PathAccess::Read) {
                    Ok(p)
                        if p.is_dir()
                            && exec.is_some()
                            && !full_path
                            && pat.contains(['/', '\\']) =>
                    {
                        return Err(format!(
                            "'{pat}' is a folder, and a pattern is compared with names only (for everything inside it: fd . '{pat}' -x ...)"
                        ));
                    }
                    Ok(p) if p.is_dir() && exec.is_none() => {
                        roots.push(p);
                        operands.push(pat);
                    }
                    _ => {
                        pattern_opt = Some(pat);
                        roots.push(ctx.resolve_path(cwd, ".", PathAccess::Read)?);
                    }
                }
            } else {
                pattern_opt = Some(pat);
                for raw in rest {
                    let resolved = ctx.resolve_path(cwd, &raw, PathAccess::Read)?;
                    if resolved.exists() {
                        roots.push(resolved);
                        operands.push(raw);
                    } else {
                        let _ = writeln!(err_out, "fd: '{raw}': No such file or directory");
                    }
                }
            }
        }
    }
    let roots: Vec<PathBuf> = roots
        .into_iter()
        .map(|p| if p.is_dir() { canonicalize_clean(&p).unwrap_or(p) } else { p })
        .collect();

    let prefixes = OperandPrefixes::new(&roots, &operands, keep_dot);
    let add_dot = keep_dot && operands.is_empty();
    let mut glob_ov: Option<Override> = None;
    let mut regex_matcher = None;
    let mut auto_glob_note: Option<String> = None;
    if let Some(p) = &pattern_opt {
        if glob_mode {
            glob_ov = Some(build_fd_glob(p)?);
        } else {
            let mut b = RegexMatcherBuilder::new();
            b.fixed_strings(fixed_strings);
            case_mode.apply(&mut b);
            match b.build(p) {
                Ok(m) => regex_matcher = Some(m),
                Err(regex_err) => {
                    // `*.rs` is not a regex at all. It is retried as a glob only after the
                    // regex engine rejected it, so every valid regex keeps its meaning.
                    let as_glob = if !fixed_strings && looks_like_glob_pattern(p) {
                        build_fd_glob(p).ok()
                    } else {
                        None
                    };
                    let Some(ov) = as_glob else {
                        return Err(format!(
                            "invalid pattern '{p}': {regex_err}\n(hint: pass -g for globs or -F for literal)"
                        ));
                    };
                    glob_ov = Some(ov);
                    auto_glob_note = Some(format!(
                        "auto-glob: treated '{p}' as glob (pass -g to silence)"
                    ));
                }
            }
        }
    }

    let no_types = FileTypes::none();
    let walk_cfg = WalkConfig {
        roots: &roots,
        cwd,
        standard_filters: true,
        hidden,
        no_ignore,
        max_depth,
        globs: &excludes,
        types: &no_types,
        name_filter: None,
    };
    let ov_base = WorkspaceWalk::override_base(&roots, cwd);
    let ov = WorkspaceWalk::compile_overrides(ov_base, &excludes)?;
    // Filter inside the visit closure so rejected entries never allocate an
    // owned `WalkedFile`; only matches are pushed.
    let matched: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let outcome = WorkspaceWalk::visit_entries_parallel(
        &walk_cfg,
        ctx,
        ov.as_ref(),
        false,
        false,
        false,
        Vec::<String>::new,
        |local, entry, _bytes| {
            if !types.is_empty() {
                let matches_t = types.iter().any(|t| match t {
                    'f' => entry.is_file,
                    'd' => entry.is_dir,
                    'l' => entry.is_symlink,
                    _ => false,
                });
                if !matches_t {
                    return;
                }
            }
            if !exts.is_empty() && (!entry.is_file || !exts.iter().any(|e| e == entry.ext_lower)) {
                return;
            }
            let rel: &str = entry.rel_path.as_ref();
            let fname_or_rel = if entry.file_name.is_empty() { rel } else { entry.file_name };
            let target_str = if full_path { rel } else { fname_or_rel };
            if let Some(ref gp) = glob_ov {
                if !gp.matched(target_str, false).is_whitelist() {
                    return;
                }
            }
            if let Some(ref rm) = regex_matcher {
                if !matches!(rm.is_match(target_str.as_bytes()), Ok(true)) {
                    return;
                }
            }
            // Checked last: it is the only filter that costs a metadata read per entry.
            if let Some(cutoff) = changed_after {
                let recent = fs::symlink_metadata(entry.abs_path)
                    .and_then(|meta| meta.modified())
                    .is_ok_and(|mtime| mtime >= cutoff);
                if !recent {
                    return;
                }
            }
            local.push(if absolute_path {
                entry.abs_path.to_string_lossy().replace('\\', "/")
            } else {
                prefixes
                    .display(entry.abs_path, entry.multi_root_depth)
                    .unwrap_or_else(|| {
                        if add_dot {
                            format!("./{rel}")
                        } else {
                            rel.to_string()
                        }
                    })
            });
        },
        |mut local| {
            if !local.is_empty() {
                if let Ok(mut g) = matched.lock() {
                    g.append(&mut local);
                }
            }
        },
    )?;
    if outcome.aborted {
        return Ok(FindOutput {
            code: 124,
            stdout: Vec::new(),
            stderr: Vec::new(),
            external: false,
        });
    }
    let mut list = matched.into_inner().unwrap_or_default();
    // Entries the walk could not read are reported next to the matches, never instead of them.
    let mut walk_errors = outcome.errors;
    walk_errors.sort();
    walk_errors.dedup();
    for e in &walk_errors {
        let _ = writeln!(err_out, "fd: {e}");
    }

    emit_skipped_hint(&ctx.stats, outcome.skipped_ignored, "-HI");
    if let Some(note) = auto_glob_note {
        append_footer_hint(&ctx.stats, &note);
    }
    // Sort before truncating so `--max-results N` / `-1` stay deterministic
    // regardless of parallel walk order.
    list.sort();
    if let Some(limit) = max_results {
        list.truncate(limit);
    }
    if let Some(exec) = exec {
        return Ok(exec.run(&list, &parsed, err_out, cwd, env, ctx));
    }
    let mut out = if null_sep {
        list.join("\0")
    } else {
        list.join("\n")
    };
    if !out.is_empty() {
        out.push(if null_sep { '\0' } else { '\n' });
    }
    Ok(FindOutput {
        code: i32::from(!err_out.is_empty()),
        stdout: out.into_bytes(),
        stderr: err_out.into_bytes(),
        external: false,
    })
}

pub(super) struct FindCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for FindCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                match run_find_raw_sync(&args, &cwd, &env, &ctx) {
                    // Raw bytes go straight to the pipes: `find -exec cat {} +` over binary
                    // files reaches the next pipeline stage unchanged.
                    Ok(found) => {
                        if !found.stdout.is_empty() {
                            let _ = stdout.write_all(&found.stdout);
                        }
                        if !found.stderr.is_empty() {
                            let _ = stderr.write_all(&found.stderr);
                        }
                        found.code
                    }
                    Err(e) => {
                        let _ = stderr.write_line(&format!("find: {e}"));
                        if e.starts_with("[blocked by --root") { 1 } else { 2 }
                    }
                }
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

/// Tells whether a `find` expression uses `-o` or parentheses, and refuses one that the built-in
/// would read differently from GNU find.
///
/// The built-in is more lenient than GNU find in a few places. That is kept for plain
/// expressions, but anything that could select other files here belongs to the real `find`, and
/// so does every `-exec`: the command may be `rm`.
fn grouped_find(starts: &[String], expr: &[String]) -> Result<bool, String> {
    let mut grouped = false;
    // GNU find prints and matches such a start point with its slash.
    let mut mismatch = starts
        .iter()
        .find(|start| start.ends_with(['/', '\\']))
        .map(|start| format!("unsupported start point '{start}' together with '-o' or parentheses"));
    let mut i = 0;
    while i < expr.len() {
        let test = expr[i].as_str();
        let value = expr.get(i + 1).map_or("", String::as_str);
        let same = match test {
            "(" | ")" | "-o" | "-or" => {
                grouped = true;
                i += 1;
                continue;
            }
            "-name" | "-iname" | "-path" => {
                !["\\", "**", "[^", "[:", "[.", "[="]
                    .iter()
                    .any(|syntax| value.contains(syntax))
                    && glob::Pattern::new(value).is_ok()
            }
            // An age such as `2h` or `2 days` means something else to GNU find.
            "-newermt" => value.starts_with('@') || value.as_bytes().get(4) == Some(&b'-'),
            "-maxdepth" | "-mindepth" | "-type" | "-size" => true,
            "-exec" => {
                let command = &expr[i + 1..];
                i += command.iter().take_while(|word| *word != ";" && *word != "+").count();
                false
            }
            _ => {
                i += 1;
                continue;
            }
        };
        if !same && mismatch.is_none() {
            mismatch = Some(format!(
                "unsupported '{test} {value}' together with '-o' or parentheses"
            ));
        }
        i += 2;
    }
    match mismatch {
        Some(why) if grouped => Err(why),
        _ => Ok(grouped),
    }
}

/// The name `-name` sees for a start point: the last part of the operand as it was typed, so
/// `.` stays `.` and does not become the name of the current directory.
fn start_point_name(raw: &str) -> String {
    let name = raw
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    if name.is_empty() { "/" } else { name }.to_string()
}

/// Pre-scans `find` arguments for unsupported predicates so external fallback can run
/// before the built-in walks the filesystem.
///
/// The built-in applies every test and then runs one action. In `-exec grep -q x {} \; -exec rm
/// {} \;` the first action decides which files the second one gets, so an expression that goes
/// on after an action belongs to the real `find`.
pub(super) fn check_find_unsupported_expr(args: &[String]) -> Option<String> {
    let mut i = 0;
    let mut action = false;
    let mut paren_depth: usize = 0;
    let mut has_top_level_or = false;
    let mut prev_is_not = false;
    let mut prev_is_or = false;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with('-') || matches!(a.as_str(), "!" | "(" | ")") {
            break;
        }
        i += 1;
    }
    if let Err(why) = grouped_find(&args[..i], &args[i..]) {
        return Some(format!("find: {why}"));
    }
    while i < args.len() {
        if action {
            return Some(format!(
                "find: unsupported flag/expression '{}' after an action",
                args[i]
            ));
        }
        match args[i].as_str() {
            "!" | "-not" => {
                prev_is_not = true;
                prev_is_or = false;
                i += 1;
            }
            "-a" | "-and" => {
                prev_is_not = false;
                prev_is_or = false;
                i += 1;
            }
            "-o" | "-or" => {
                if paren_depth == 0 {
                    has_top_level_or = true;
                }
                prev_is_not = false;
                prev_is_or = true;
                i += 1;
            }
            "(" => {
                paren_depth += 1;
                prev_is_not = false;
                prev_is_or = false;
                i += 1;
            }
            ")" => {
                paren_depth = paren_depth.saturating_sub(1);
                prev_is_not = false;
                prev_is_or = false;
                i += 1;
            }
            "-print" | "-print0" => {
                if paren_depth > 0 || has_top_level_or || prev_is_or || prev_is_not {
                    return Some(format!(
                        "find: unsupported action '{}' inside boolean expression",
                        args[i]
                    ));
                }
                action = true;
                prev_is_not = false;
                prev_is_or = false;
                i += 1;
            }
            "-type" if args.get(i + 1).is_some_and(|v| find_types(v).is_none()) => {
                return Some(format!(
                    "find: unsupported flag/expression '-type {}'",
                    args[i + 1]
                ));
            }
            "-maxdepth" | "-mindepth" | "-type" | "-name" | "-iname" | "-path" | "-size"
            | "-newermt" => {
                prev_is_not = false;
                prev_is_or = false;
                i += 2;
            }
            "-exec" => {
                if paren_depth > 0 || has_top_level_or || prev_is_or || prev_is_not {
                    return Some(
                        "find: unsupported action '-exec' inside boolean expression".to_string(),
                    );
                }
                action = true;
                prev_is_not = false;
                prev_is_or = false;
                i += 1;
                while i < args.len() && args[i] != ";" && args[i] != "+" {
                    i += 1;
                }
                i += 1;
            }
            other => return Some(format!("find: unsupported flag/expression '{other}'")),
        }
    }
    None
}

#[derive(Clone)]
enum FindExpr {
    True,
    Type(Vec<char>),
    Name { ci: bool, pat: glob::Pattern },
    Path { exact: bool, pat: glob::Pattern },
    Size(SizeFilter),
    Newer(SystemTime),
    Not(Box<FindExpr>),
    And(Box<FindExpr>, Box<FindExpr>),
    Or(Box<FindExpr>, Box<FindExpr>),
}

/// One start point of `find`: where it is, how to print what is below it, and its `-name`.
struct FindStart {
    root: PathBuf,
    prefix: DisplayPrefix,
    name: String,
}

struct FindEvalCtx<'a> {
    entry: &'a ignore::DirEntry,
    cwd: &'a Path,
    displays: &'a [FindStart],
    file_name: &'a str,
    file_name_lower: Option<String>,
    rel: Option<String>,
    meta: Option<Option<std::fs::Metadata>>,
}

impl<'a> FindEvalCtx<'a> {
    fn rel(&mut self) -> &str {
        if self.rel.is_none() {
            let path = self.entry.path();
            let display = if self.displays.len() == 1 {
                self.displays.first()
            } else {
                // Depth identifies the starting directory even for overlapping roots.
                let start = path.ancestors().nth(self.entry.depth());
                self.displays
                    .iter()
                    .find(|s| Some(s.root.as_path()) == start)
            };
            let rel = match display {
                Some(s) => s.prefix.format_walk_entry(&s.root, path, None).into_owned(),
                None => format_path_display(self.cwd, path),
            };
            self.rel = Some(rel);
        }
        self.rel.as_deref().unwrap_or("")
    }

    fn metadata(&mut self) -> Option<&std::fs::Metadata> {
        if self.meta.is_none() {
            self.meta = Some(self.entry.metadata().ok());
        }
        self.meta.as_ref().and_then(Option::as_ref)
    }

    fn eval(&mut self, expr: &FindExpr) -> bool {
        match expr {
            FindExpr::True => true,
            FindExpr::Type(kinds) => self.entry.file_type().is_some_and(|f| {
                kinds.iter().any(|kind| match kind {
                    'f' => f.is_file(),
                    'd' => f.is_dir(),
                    _ => f.is_symlink(),
                })
            }),
            FindExpr::Name { ci: false, pat } => pat.matches(self.file_name),
            FindExpr::Name { ci: true, pat } => {
                let lower = self
                    .file_name_lower
                    .get_or_insert_with(|| self.file_name.to_ascii_lowercase());
                pat.matches(lower)
            }
            FindExpr::Path { exact, pat } => {
                let rel = self.rel();
                // Retain support for matching a plain pattern against a dotted result.
                pat.matches(rel)
                    || (!exact
                        && rel
                            .strip_prefix("./")
                            .is_some_and(|plain| pat.matches(plain)))
            }
            FindExpr::Size(size) => self.metadata().is_some_and(|m| {
                // Git's `find` sees 0 bytes for a folder; Windows reports the size of its index.
                let empty = cfg!(windows) && m.is_dir();
                size.matches(if empty { 0 } else { m.len() })
            }),
            FindExpr::Newer(cutoff) => {
                // `-newermt` is strict: modified *after* the given instant.
                self.metadata()
                    .and_then(|m| m.modified().ok())
                    .is_some_and(|mtime| mtime > *cutoff)
            }
            FindExpr::Not(inner) => !self.eval(inner),
            FindExpr::And(lhs, rhs) => self.eval(lhs) && self.eval(rhs),
            FindExpr::Or(lhs, rhs) => self.eval(lhs) || self.eval(rhs),
        }
    }
}

struct FindParser<'a> {
    args: &'a [String],
    pos: usize,
    max_depth: Option<usize>,
    min_depth: usize,
    null_sep: bool,
    printed: bool,
    exec_cmd: Option<(String, Vec<String>, bool)>,
    depth: usize,
    nesting: usize,
    grouped: bool,
    has_top_level_or: bool,
}

impl<'a> FindParser<'a> {
    fn new(args: &'a [String], pos: usize) -> Self {
        Self {
            args,
            pos,
            max_depth: None,
            min_depth: 0,
            null_sep: false,
            printed: false,
            exec_cmd: None,
            depth: 0,
            nesting: 0,
            grouped: false,
            has_top_level_or: false,
        }
    }

    fn peek(&self) -> Option<&'a str> {
        self.args.get(self.pos).map(String::as_str)
    }

    fn has_action(&self) -> bool {
        self.printed || self.null_sep || self.exec_cmd.is_some()
    }

    fn starts_term(&self) -> bool {
        matches!(
            self.peek(),
            Some(
                "!" | "-not"
                    | "("
                    | "-maxdepth"
                    | "-mindepth"
                    | "-type"
                    | "-name"
                    | "-iname"
                    | "-path"
                    | "-size"
                    | "-newermt"
                    | "-print"
                    | "-print0"
                    | "-exec"
            )
        )
    }

    fn parse_all(&mut self) -> Result<FindExpr, String> {
        if self.pos >= self.args.len() {
            return Ok(FindExpr::True);
        }
        let (starts, expr) = self.args.split_at(self.pos);
        self.grouped = grouped_find(starts, expr)?;
        let expr = self.parse_or()?;
        if let Some(extra) = self.peek() {
            if self.has_action() {
                return Err(format!("unsupported expression '{extra}' after an action"));
            }
            if extra == ")" {
                return Err("unexpected ')'".to_string());
            }
            return Err(format!("unsupported expression '{extra}'"));
        }
        Ok(expr)
    }

    fn parse_or(&mut self) -> Result<FindExpr, String> {
        let mut lhs = self.parse_and()?;
        while let Some(op @ ("-o" | "-or")) = self.peek() {
            if self.has_action() {
                return Err(format!("unsupported expression '{op}' after an action"));
            }
            if self.depth == 0 {
                self.has_top_level_or = true;
            }
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = FindExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<FindExpr, String> {
        let mut lhs = self.parse_not()?;
        loop {
            if let Some(op @ ("-a" | "-and")) = self.peek() {
                if self.has_action() {
                    return Err(format!("unsupported expression '{op}' after an action"));
                }
                self.pos += 1;
                let rhs = self.parse_not()?;
                lhs = FindExpr::And(Box::new(lhs), Box::new(rhs));
            } else if self.starts_term() {
                if self.has_action() {
                    let next = self.peek().unwrap_or("");
                    return Err(format!("unsupported expression '{next}' after an action"));
                }
                let rhs = self.parse_not()?;
                lhs = FindExpr::And(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<FindExpr, String> {
        const MAX_NESTING: usize = 100;
        if self.nesting == MAX_NESTING {
            return Err("expression is nested too deeply".to_string());
        }
        self.nesting += 1;
        let expr = self.parse_negation();
        self.nesting -= 1;
        expr
    }

    fn parse_negation(&mut self) -> Result<FindExpr, String> {
        if matches!(self.peek(), Some("!" | "-not")) {
            self.pos += 1;
            if let Some(act @ ("-print" | "-print0" | "-exec")) = self.peek() {
                return Err(format!(
                    "unsupported action '{act}' inside boolean expression"
                ));
            }
            let inner = self.parse_not()?;
            Ok(FindExpr::Not(Box::new(inner)))
        } else {
            self.parse_primary()
        }
    }

    fn parse_primary(&mut self) -> Result<FindExpr, String> {
        let Some(tok) = self.peek() else {
            return Err("expected expression".to_string());
        };
        if self.has_action() {
            return Err(format!("unsupported expression '{tok}' after an action"));
        }
        match tok {
            "(" => {
                self.pos += 1;
                if self.peek() == Some(")") {
                    return Err("empty '()' expression".to_string());
                }
                self.depth += 1;
                let inner = self.parse_or()?;
                self.depth -= 1;
                if self.peek() != Some(")") {
                    return Err("unmatched '('".to_string());
                }
                self.pos += 1;
                Ok(inner)
            }
            ")" => Err("unexpected ')'".to_string()),
            "-maxdepth" => {
                self.pos += 1;
                let v = self
                    .args
                    .get(self.pos)
                    .ok_or("-maxdepth requires a value")?;
                self.max_depth = Some(
                    v.parse()
                        .map_err(|_| format!("invalid -maxdepth '{v}'"))?,
                );
                self.pos += 1;
                Ok(FindExpr::True)
            }
            "-mindepth" => {
                self.pos += 1;
                let v = self
                    .args
                    .get(self.pos)
                    .ok_or("-mindepth requires a value")?;
                self.min_depth = v
                    .parse()
                    .map_err(|_| format!("invalid -mindepth '{v}'"))?;
                self.pos += 1;
                Ok(FindExpr::True)
            }
            "-type" => {
                self.pos += 1;
                let v = self.args.get(self.pos).ok_or("-type requires a value")?;
                let kinds = find_types(v).ok_or_else(|| format!("unsupported -type '{v}'"))?;
                self.pos += 1;
                Ok(FindExpr::Type(kinds))
            }
            "-name" => {
                self.pos += 1;
                let v = self.args.get(self.pos).ok_or("-name requires a pattern")?;
                let pat =
                    glob::Pattern::new(v).map_err(|e| format!("invalid -name '{v}': {e}"))?;
                self.pos += 1;
                Ok(FindExpr::Name { ci: false, pat })
            }
            "-iname" => {
                self.pos += 1;
                let v = self.args.get(self.pos).ok_or("-iname requires a pattern")?;
                let pat = glob::Pattern::new(&v.to_ascii_lowercase())
                    .map_err(|e| format!("invalid -iname '{v}': {e}"))?;
                self.pos += 1;
                Ok(FindExpr::Name { ci: true, pat })
            }
            "-path" => {
                self.pos += 1;
                let v = self.args.get(self.pos).ok_or("-path requires a pattern")?;
                let pat =
                    glob::Pattern::new(v).map_err(|e| format!("invalid -path '{v}': {e}"))?;
                self.pos += 1;
                Ok(FindExpr::Path {
                    exact: self.grouped,
                    pat,
                })
            }
            "-size" => {
                self.pos += 1;
                let v = self.args.get(self.pos).ok_or("-size requires a value")?;
                let sf = SizeFilter::parse(v)?;
                self.pos += 1;
                Ok(FindExpr::Size(sf))
            }
            "-newermt" => {
                self.pos += 1;
                let v = self
                    .args
                    .get(self.pos)
                    .ok_or("-newermt requires a date or an age")?;
                let cutoff = parse_time_spec(v, SystemTime::now())
                    .map_err(|why| format!("invalid -newermt: {why}"))?;
                self.pos += 1;
                Ok(FindExpr::Newer(cutoff))
            }
            "-exec" => {
                if self.depth > 0 || self.has_top_level_or {
                    return Err(
                        "unsupported action '-exec' inside boolean expression".to_string(),
                    );
                }
                self.pos += 1;
                let mut cmd_parts = Vec::new();
                let mut batch_plus = false;
                while self.pos < self.args.len() {
                    if self.args[self.pos] == ";" {
                        break;
                    }
                    if self.args[self.pos] == "+" {
                        batch_plus = true;
                        break;
                    }
                    cmd_parts.push(self.args[self.pos].clone());
                    self.pos += 1;
                }
                if self.pos >= self.args.len() {
                    return Err("-exec missing ';' or '+' terminator".to_string());
                }
                if cmd_parts.is_empty() {
                    return Err("-exec missing command".to_string());
                }
                let prog = cmd_parts.remove(0);
                self.exec_cmd = Some((prog, cmd_parts, batch_plus));
                self.pos += 1;
                Ok(FindExpr::True)
            }
            "-print0" => {
                if self.depth > 0 || self.has_top_level_or {
                    return Err(
                        "unsupported action '-print0' inside boolean expression".to_string(),
                    );
                }
                self.null_sep = true;
                self.pos += 1;
                Ok(FindExpr::True)
            }
            "-print" => {
                if self.depth > 0 || self.has_top_level_or {
                    return Err(
                        "unsupported action '-print' inside boolean expression".to_string(),
                    );
                }
                self.printed = true;
                self.pos += 1;
                Ok(FindExpr::True)
            }
            other => Err(format!("unsupported expression '{other}'")),
        }
    }
}

/// The kinds in `find -type f` or `-type f,d`, when the built-in can tell all of them apart.
fn find_types(raw: &str) -> Option<Vec<char>> {
    raw.split(',')
        .map(|kind| match kind {
            "f" => Some('f'),
            "d" => Some('d'),
            "l" => Some('l'),
            _ => None,
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SizeCmp {
    Less,
    Exactly,
    More,
}

/// `find -size [+-]N[cwbkMG]`. As in GNU find, a file's size is rounded *up* to whole units
/// before the comparison (so `-size -1M` only matches empty files) and a bare number counts
/// 512-byte blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SizeFilter {
    cmp: SizeCmp,
    count: u64,
    unit_bytes: u64,
}

impl SizeFilter {
    fn parse(raw: &str) -> Result<Self, String> {
        let (cmp, body) = match raw.as_bytes().first() {
            Some(b'+') => (SizeCmp::More, &raw[1..]),
            Some(b'-') => (SizeCmp::Less, &raw[1..]),
            _ => (SizeCmp::Exactly, raw),
        };
        let digits = body.bytes().take_while(u8::is_ascii_digit).count();
        let unit_bytes = match &body[digits..] {
            "" | "b" => 512,
            "c" => 1,
            "w" => 2,
            "k" => 1 << 10,
            "M" => 1 << 20,
            "G" => 1 << 30,
            _ => 0,
        };
        let count = body[..digits].parse::<u64>().ok();
        match (count, unit_bytes) {
            (Some(count), 1..) => Ok(Self {
                cmp,
                count,
                unit_bytes,
            }),
            _ => Err(format!("invalid -size '{raw}' (expected [+-]N[cwbkMG])")),
        }
    }

    fn matches(&self, len: u64) -> bool {
        let units = len.div_ceil(self.unit_bytes);
        match self.cmp {
            SizeCmp::Less => units < self.count,
            SizeCmp::Exactly => units == self.count,
            SizeCmp::More => units > self.count,
        }
    }
}

/// Result of one `find` run. The byte vectors hold exactly what `-exec` commands wrote
/// (never decoded), preceded on stderr by find's own messages.
pub(super) struct FindOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// True when a `-exec` command ran as an external process; decides which code page a
    /// text caller uses to decode the bytes.
    pub external: bool,
}

/// Text wrapper over [`run_find_raw_sync`] for callers that want decoded strings (the
/// direct-dispatch table in `exec.rs`). Binary `-exec` output is decoded lossily here; the
/// raw function keeps it intact.
#[cfg(test)]
pub(super) fn run_find_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), String> {
    let found = run_find_raw_sync(args, cwd, env, ctx)?;
    let pref = if found.external {
        crate::encoding::fallback_preference_from_env_map(Some(env))
    } else {
        ctx.fallback_preference()
    };
    let out = crate::encoding::decode_vec_smart(found.stdout, pref, true);
    let err = crate::encoding::decode_vec_smart(found.stderr, pref, true);
    ctx.record_lossy_replacements(out.invalid_sequences + err.invalid_sequences);
    Ok((found.code, out.text, err.text))
}

/// Runs `find`.
///
/// A start point that does not exist is reported on stderr and the remaining ones are still
/// walked; an entry the walk could not read is reported the same way. Either makes the exit
/// code 1 (a failing `-exec` command's code takes precedence) and neither discards the
/// matches that were found. `Err` is reserved for requests that cannot run at all (bad
/// expression, `--root` violation).
pub(super) fn run_find_raw_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
) -> Result<FindOutput, String> {
    let stats = &ctx.stats;
    let mut i = 0;
    while i < args.len() && !(args[i].starts_with('-') || matches!(args[i].as_str(), "!" | "(" | ")"))
    {
        i += 1;
    }
    let start_points: Vec<&str> = if i == 0 {
        vec!["."]
    } else {
        args[..i].iter().map(String::as_str).collect()
    };
    let mut err_out = String::new();
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut displays = Vec::new();
    for raw in &start_points {
        // A `--root` violation stays fatal; a start point that simply does not exist is not.
        let resolved = ctx.resolve_path(cwd, raw, PathAccess::Read)?;
        if !resolved.exists() {
            let _ = writeln!(err_out, "find: '{raw}': No such file or directory");
            continue;
        }
        let root = if resolved.is_dir() {
            canonicalize_clean(&resolved).unwrap_or(resolved)
        } else {
            resolved
        };
        // Keep the operand spelling separate from the canonical path used for I/O.
        let prefix =
            operand_prefix(raw, true).unwrap_or_else(|| DisplayPrefix::resolve(cwd, &root));
        displays.push(FindStart {
            root: root.clone(),
            prefix,
            name: start_point_name(raw),
        });
        roots.push(root);
    }

    let mut parser = FindParser::new(args, i);
    let expr = Arc::new(parser.parse_all()?);
    let max_depth = parser.max_depth;
    let min_depth = parser.min_depth;
    let exec_cmd = parser.exec_cmd;
    let null_sep = parser.null_sep;

    let out_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let walk_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let cwd_owned = cwd.to_path_buf();
    let displays = Arc::new(displays);

    struct FlushFind {
        local: Vec<String>,
        shared: Arc<Mutex<Vec<String>>>,
        local_errs: Vec<String>,
        shared_errs: Arc<Mutex<Vec<String>>>,
    }
    impl Drop for FlushFind {
        fn drop(&mut self) {
            if !self.local.is_empty() {
                if let Ok(mut g) = self.shared.lock() {
                    g.append(&mut self.local);
                }
            }
            if !self.local_errs.is_empty() {
                if let Ok(mut g) = self.shared_errs.lock() {
                    g.append(&mut self.local_errs);
                }
            }
        }
    }

    // With every start point missing there is nothing to walk (and no first root to seed
    // the walker with): the errors collected above are the whole result.
    if !roots.is_empty() {
        let permit = WalkPermit::acquire();
        let wb = build_walk(
            &roots,
            false,
            true,
            true,
            max_depth,
            false,
            permit.threads(),
        );
        wb.build_parallel().run(|| {
            let out_paths = out_paths.clone();
            let walk_errors = walk_errors.clone();
            let expr = expr.clone();
            let cwd_owned = cwd_owned.clone();
            let displays = displays.clone();
            let ctx_worker = ctx.clone();
            let mut flush = FlushFind {
                local: Vec::new(),
                shared: out_paths,
                local_errs: Vec::new(),
                shared_errs: walk_errors,
            };

            Box::new(move |entry| {
                if ctx_worker.stats.abort_flag.load(Ordering::Relaxed) {
                    return WalkState::Quit;
                }
                let e = match entry {
                    Ok(e) => e,
                    Err(err) => {
                        // An unreadable directory is reported; everything else is still listed.
                        flush.local_errs.push(err.to_string());
                        return WalkState::Continue;
                    }
                };
                if e.depth() < min_depth {
                    return WalkState::Continue;
                }
                if ctx_worker.root.is_some()
                    && e.path_is_symlink()
                    && ctx_worker
                        .resolve_path(&cwd_owned, &e.path().to_string_lossy(), PathAccess::Read)
                        .is_err()
                {
                    return WalkState::Continue;
                }
                let start = (e.depth() == 0)
                    .then(|| displays.iter().find(|s| s.root == e.path()))
                    .flatten();
                let file_name = match start {
                    Some(s) => s.name.as_str(),
                    None => e.path().file_name().and_then(|n| n.to_str()).unwrap_or(""),
                };
                let mut eval_ctx = FindEvalCtx {
                    entry: &e,
                    cwd: &cwd_owned,
                    displays: &displays,
                    file_name,
                    file_name_lower: None,
                    rel: None,
                    meta: None,
                };
                if !eval_ctx.eval(&expr) {
                    return WalkState::Continue;
                }
                let rel = eval_ctx.rel().to_string();
                flush.local.push(rel);
                WalkState::Continue
            })
        });
    }

    if stats.abort_flag.load(Ordering::Relaxed) {
        return Ok(FindOutput {
            code: 124,
            stdout: Vec::new(),
            stderr: Vec::new(),
            external: false,
        });
    }
    let mut list = out_paths.lock().map_err(|_| "lock poisoned".to_string())?;
    list.sort();
    {
        let mut errs = walk_errors
            .lock()
            .map_err(|_| "lock poisoned".to_string())?;
        errs.sort();
        errs.dedup();
        for e in errs.iter() {
            let _ = writeln!(err_out, "find: {e}");
        }
    }
    // Missing start points and unreadable entries make the run exit 1, matches included.
    let own_error_code = i32::from(!err_out.is_empty());

    if let Some((prog, tpl, batch_plus)) = exec_cmd {
        let mut found = FindOutput {
            code: 0,
            stdout: Vec::new(),
            stderr: err_out.into_bytes(),
            external: false,
        };
        // Each command's stdout/stderr is appended as raw bytes: nothing is decoded between
        // the command and whoever reads find's output. The shared helper also bounds
        // `find -exec find -exec ...` nesting and reports capture-cap truncation.
        let run_exec = |full_args: &[String], found: &mut FindOutput| {
            let out = crate::builtins_text::dispatch_nested_raw(
                "find", &prog, full_args, cwd, env, ctx, None,
            );
            if out.exit_code != 0 {
                found.code = out.exit_code;
            }
            found.external |= out.external;
            found.stdout.extend_from_slice(&out.stdout);
            found.stderr.extend_from_slice(&out.stderr);
        };
        if batch_plus {
            const FIND_BATCH_CMD_BUDGET: usize = 16_384;
            let tpl_fixed_bytes: usize = tpl
                .iter()
                .filter(|t| t.as_str() != "{}")
                .map(|t| t.len() + 3)
                .sum::<usize>()
                + prog.len()
                + 16;
            let has_placeholder = tpl.iter().any(|t| t == "{}");
            let mut offset = 0usize;
            while offset < list.len() {
                if stats.abort_flag.load(Ordering::Relaxed) {
                    found.code = 124;
                    return Ok(found);
                }
                let mut used_bytes = tpl_fixed_bytes;
                let mut end = offset;
                while end < list.len() {
                    let arg_cost = list[end].len() + 3;
                    if end > offset && used_bytes.saturating_add(arg_cost) > FIND_BATCH_CMD_BUDGET {
                        break;
                    }
                    used_bytes = used_bytes.saturating_add(arg_cost);
                    end += 1;
                }
                let chunk = &list[offset..end];
                offset = end;

                let mut full_args = Vec::with_capacity(tpl.len() + chunk.len());
                if has_placeholder {
                    for t in &tpl {
                        if t == "{}" {
                            full_args.extend(chunk.iter().cloned());
                        } else {
                            full_args.push(t.clone());
                        }
                    }
                } else {
                    full_args.extend(tpl.iter().cloned());
                    full_args.extend(chunk.iter().cloned());
                }
                run_exec(&full_args, &mut found);
            }
        } else {
            for item in list.iter() {
                if stats.abort_flag.load(Ordering::Relaxed) {
                    found.code = 124;
                    return Ok(found);
                }
                let full_args: Vec<String> = tpl.iter().map(|t| t.replace("{}", item)).collect();
                run_exec(&full_args, &mut found);
            }
        }
        if found.code == 0 {
            found.code = own_error_code;
        }
        return Ok(found);
    }

    let separator = if null_sep { "\0" } else { "\n" };
    let mut out = list.join(separator);
    if !out.is_empty() {
        out.push_str(separator);
    }
    Ok(FindOutput {
        code: own_error_code,
        stdout: out.into_bytes(),
        stderr: err_out.into_bytes(),
        external: false,
    })
}

// Keep unused-import lints quiet on platforms/configs where NoError isn't directly named
const _: Option<NoError> = None;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::run_command;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fastsh_search_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Like `temp_dir`, but spelled canonically (no 8.3 short names) for tests that compare
    /// paths or look at a directory's ancestors.
    fn canonical_temp_dir(tag: &str) -> PathBuf {
        let dir = temp_dir(tag);
        canonicalize_clean(&dir).unwrap_or(dir)
    }

    fn test_ctx() -> ExecCtx {
        ExecCtx {
            stats: Arc::new(ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        }
    }

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    /// Output lines, sorted, with `\` turned into `/` and a leading `./` removed.
    fn sorted_lines(stdout: &str) -> Vec<String> {
        let mut lines: Vec<String> = stdout
            .lines()
            .map(|l| l.replace('\\', "/").trim_start_matches("./").to_string())
            .collect();
        lines.sort();
        lines
    }

    fn write_file(base: &Path, rel: &str, content: &str) {
        let path = base.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// Runs `rg` (`is_rg`) or `grep` in-process on the paths named in `args` and returns
    /// `(exit code, stdout, stderr)`. A request that cannot run at all comes back as its exit
    /// code with the message in the stderr slot.
    fn search(is_rg: bool, args: &[&str], cwd: &Path) -> (i32, String, String) {
        match run_search_sync(is_rg, &argv(args), cwd, false, None, None, &test_ctx()) {
            Ok(done) => done,
            Err((code, message)) => (code, String::new(), message),
        }
    }

    /// Like `search`, but searches `input` as piped standard input instead of files.
    fn search_stdin(is_rg: bool, args: &[&str], cwd: &Path, input: &[u8]) -> (i32, String, String) {
        let (mut reader, mut writer) = deno_task_shell::pipe();
        writer.write_all(input).unwrap();
        drop(writer);
        match run_search_sync(
            is_rg,
            &argv(args),
            cwd,
            true,
            Some(&mut reader),
            None,
            &test_ctx(),
        ) {
            Ok(done) => done,
            Err((code, message)) => (code, String::new(), message),
        }
    }

    #[test]
    fn bre_translation_swaps_escaped_and_bare_operators() {
        let cases = [
            (r"test(\|foo", r"test\(|foo"),
            (r"foo\|bar", "foo|bar"),
            (r"a\{1,3\}", "a{1,3}"),
            (r"^\(ab\|cd\)\+$", "^(ab|cd)+$"),
            (r"^ab\{2\}c\?d$", "^ab{2}c?d$"),
            ("^(a|+){}?$", r"^\(a\|\+\)\{\}\?$"),
            // A literal `[` inside a bracket does not nest: the trailing `(` stays literal.
            ("[a[b](", r"[a\[b]\("),
            ("^[[:alpha:]+|]($", r"^[[:alpha:]+|]\($"),
            ("[[=e=][.-.]](", r"[[=e=][.-.]]\("),
            ("^[]][^]]($", r"^[]][^]]\($"),
            (r"^a\\($", r"^a\\\($"),
            (r"^\p{Greek}($", r"^\p{Greek}\($"),
            ("*star", r"\*star"),
            ("^*star", r"^\*star"),
            (r"\(*x\)", r"(\*x)"),
            ("a*b", "a*b"),
            (r"\.\*", r"\.\*"),
            ("plain", "plain"),
        ];
        for (bre, ere) in cases {
            assert_eq!(basic_regex_to_rust(bre), ere, "BRE {bre:?}");
        }
    }

    #[tokio::test]
    async fn explicit_carriage_return_is_data_for_grep_and_rg() {
        for tool in ["grep -E", "rg"] {
            for (pattern, count) in [
                (r"500( |\r?$)", "3"),
                (r"500\r$", "1"),
                (r"500[ \r]", "2"),
                (r"500[ \x0d]", "2"),
                (r"500\x0d$", "1"),
                ("500$", "2"),
            ] {
                let cmd = format!(r"printf '500\r\n500\n500 ok\n5000\n' | {tool} -c '{pattern}'");
                let result = run_command(&cmd, None, None).await.unwrap();
                assert_eq!(result.exit_code, 0, "{cmd}: {}", result.stderr);
                assert_eq!(result.stdout.trim(), count, "{cmd}");
            }
        }
    }

    #[tokio::test]
    async fn grep_uses_basic_regex_operators_by_default() {
        for (command, expected) in [
            (r#"echo "test(1)" | grep "^test(\|^foo""#, "test(1)"),
            (r"echo bar | grep 'foo\|bar'", "bar"),
            (r"echo xaaay | grep 'xa\{1,3\}y'", "xaaay"),
            (r"echo 'xb(' | grep 'x[a[b]('", "xb("),
            (r"echo cdcd | grep -e '^foo$' -e '^\(ab\|cd\)\+$'", "cdcd"),
            (r"echo '(a|+){}?' | grep '^(a|+){}?$'", "(a|+){}?"),
            (r"echo '+(' | grep '^[[:alpha:]+|]($'", "+("),
            (r"echo 'test(1)' | grep --counts -e '^test('", "^test(\t1"),
        ] {
            let result = run_command(command, None, None).await.unwrap();
            assert_eq!(result.exit_code, 0, "{command}: {}", result.stderr);
            assert_eq!(result.stdout.trim_end(), expected, "{command}");
        }
        // In BRE a bare `|` is literal, so plain `foo|bar` does not alternate.
        let r = run_command(r"echo bar | grep 'foo|bar'", None, None).await.unwrap();
        assert_eq!(r.exit_code, 1, "{}", r.stdout);
    }

    #[tokio::test]
    async fn grep_extended_fixed_and_rg_patterns_keep_their_syntax() {
        for (command, expected) in [
            (r"echo cdcd | grep -E '^(ab|cd)+$'", "cdcd"),
            (r"echo bar | grep -E 'foo|bar'", "bar"),
            (r"echo '^a+b$' | grep -F '^a+b$'", "^a+b$"),
            (r"echo 'a\|b' | grep -F 'a\|b'", r"a\|b"),
            (r"echo cdcd | rg '^(ab|cd)+$'", "cdcd"),
            (r"echo bar | rg 'foo|bar'", "bar"),
        ] {
            let result = run_command(command, None, None).await.unwrap();
            assert_eq!(result.exit_code, 0, "{command}: {}", result.stderr);
            assert_eq!(result.stdout.trim_end(), expected, "{command}");
        }
    }

    #[tokio::test]
    async fn grep_count_reports_zero_match_files_but_rg_omits_them() {
        let dir = temp_dir("count_zero");
        std::fs::write(dir.join("a.txt"), "hit\nmiss\nhit\n").unwrap();
        std::fs::write(dir.join("b.txt"), "nothing\n").unwrap();
        let cwd = dir.to_string_lossy().into_owned();

        let r = run_command("grep -c hit a.txt b.txt", Some(&cwd), None).await.unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert!(r.stdout.contains("a.txt:2"), "{}", r.stdout);
        assert!(r.stdout.contains("b.txt:0"), "{}", r.stdout);

        let r_single = run_command("grep -c hit b.txt", Some(&cwd), None).await.unwrap();
        assert_eq!(r_single.exit_code, 1, "{}", r_single.stderr);
        assert_eq!(r_single.stdout, "0\n");

        let r_rg = run_command("rg -c hit a.txt b.txt", Some(&cwd), None).await.unwrap();
        assert_eq!(r_rg.exit_code, 0, "{}", r_rg.stderr);
        assert!(r_rg.stdout.contains("a.txt:2"), "{}", r_rg.stdout);
        assert!(!r_rg.stdout.contains("b.txt"), "{}", r_rg.stdout);

        let r_l = run_command("grep -lc hit a.txt b.txt", Some(&cwd), None).await.unwrap();
        assert!(!r_l.stdout.contains("b.txt"), "-l wins over -c: {}", r_l.stdout);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn grep_and_rg_treat_dev_null_as_empty_file() {
        let dir = temp_dir("dev_null");
        std::fs::write(dir.join("f.txt"), "pat\n").unwrap();
        let cwd = dir.to_string_lossy().into_owned();

        let r = run_command("grep -c pat f.txt /dev/null", Some(&cwd), None).await.unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert!(r.stderr.is_empty(), "{}", r.stderr);
        assert!(r.stdout.contains("f.txt:1"), "{}", r.stdout);
        assert!(
            r.stdout.contains("/dev/null:0") || r.stdout.contains("NUL:0"),
            "{}",
            r.stdout
        );

        let r_prefix = run_command("grep pat f.txt NUL", Some(&cwd), None).await.unwrap();
        assert_eq!(r_prefix.exit_code, 0, "{}", r_prefix.stderr);
        assert!(r_prefix.stdout.contains("f.txt:pat"), "{}", r_prefix.stdout);

        for cmd in ["grep pat /dev/null", "rg pat /dev/null", "grep -r pat NUL", "rg -c pat NUL"] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(r.exit_code, 1, "{cmd}: {}", r.stderr);
            assert!(r.stderr.is_empty(), "{cmd}: {}", r.stderr);
            assert!(r.stdout.is_empty(), "{cmd}: {}", r.stdout);
        }
        let r_c = run_command("grep -c pat /dev/null", Some(&cwd), None).await.unwrap();
        assert_eq!(r_c.exit_code, 1);
        assert_eq!(r_c.stdout, "0\n");

        let r_root = crate::shell::run_command_with_root("grep pat f.txt /dev/null", Some(&cwd), None, Some(&dir))
            .await
            .unwrap();
        assert_eq!(r_root.exit_code, 0, "{}", r_root.stderr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn grep_missing_file_exits_2_like_rg() {
        let dir = temp_dir("missing");
        std::fs::write(dir.join("f.txt"), "pat\n").unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        for cmd in ["grep pat missing.txt", "rg pat missing.txt", "grep pat f.txt missing.txt"] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(r.exit_code, 2, "{cmd}: out={} err={}", r.stdout, r.stderr);
            assert!(r.stderr.contains("missing.txt"), "{cmd}: {}", r.stderr);
        }
        let r_q = run_command("grep -q pat f.txt missing.txt", Some(&cwd), None).await.unwrap();
        assert_eq!(r_q.exit_code, 0, "-q with a match still succeeds: {}", r_q.stderr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fd_max_results_and_filters_survive_in_visit_filtering() {
        let dir = temp_dir("fd_filter");
        for name in ["b.rs", "a.rs", "c.txt"] {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub").join("d.rs"), "x").unwrap();
        let cwd = dir.to_string_lossy().into_owned();

        let r = run_command("fd -e rs", Some(&cwd), None).await.unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        let lines: Vec<&str> = r.stdout.lines().collect();
        assert_eq!(lines, vec!["a.rs", "b.rs", "sub/d.rs"], "{}", r.stdout);

        let r_max = run_command("fd -e rs --max-results 2", Some(&cwd), None).await.unwrap();
        assert_eq!(r_max.stdout.lines().collect::<Vec<_>>(), vec!["a.rs", "b.rs"]);
        let r_one = run_command("fd -1 -e rs", Some(&cwd), None).await.unwrap();
        assert_eq!(r_one.stdout, "a.rs\n");

        let r_dir = run_command("fd -t d", Some(&cwd), None).await.unwrap();
        assert_eq!(r_dir.stdout.trim(), "sub", "{}", r_dir.stdout);
        let r_pat = run_command("fd '^c'", Some(&cwd), None).await.unwrap();
        assert_eq!(r_pat.stdout.trim(), "c.txt", "{}", r_pat.stdout);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn time_spec_parses_ages_dates_and_zones() {
        let now = UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        for (spec, secs_ago) in [
            ("30m", 1_800),
            ("2h", 7_200),
            ("2 hours ago", 7_200),
            ("2 days", 172_800),
            ("1w", 604_800),
            ("1h 30m", 5_400),
            ("1h30m", 5_400),
            ("90 SECONDS", 90),
            ("3 Weeks Ago", 1_814_400),
            ("1M", 2_630_016),
            ("1 month", 2_630_016),
            ("1y", 31_557_600),
            ("  45s  ", 45),
            ("0s", 0),
        ] {
            assert_eq!(
                parse_time_spec(spec, now),
                Ok(now - Duration::from_secs(secs_ago)),
                "{spec}"
            );
        }

        for (spec, unix_secs) in [
            ("2024-02-29T12:30:45Z", 1_709_209_845),
            ("2024-02-29 12:30:45Z", 1_709_209_845),
            ("2024-02-29t12:30:45.123z", 1_709_209_845),
            ("2024-02-29T12:30Z", 1_709_209_800),
            ("2024-02-29T12:30:45+02:00", 1_709_202_645),
            ("2024-02-29T12:30:45-0530", 1_709_229_645),
            ("2024-02-29T12:30:45+00", 1_709_209_845),
            ("2024-02-29Z", 1_709_164_800),
            ("2000-02-29T00:00:00Z", 951_782_400),
            ("1970-01-01T00:00:00Z", 0),
            ("@1700000000", 1_700_000_000),
        ] {
            assert_eq!(
                parse_time_spec(spec, now),
                Ok(UNIX_EPOCH + Duration::from_secs(unix_secs)),
                "{spec}"
            );
        }
        // Instants before 1970 are computed, not clamped.
        assert_eq!(
            parse_time_spec("1969-12-31T23:59:59Z", now),
            Ok(UNIX_EPOCH - Duration::from_secs(1))
        );

        // A date without a zone is local time: every spelling of local midnight agrees, and it
        // differs from UTC midnight by a whole number of minutes no larger than any real zone.
        let midnight = parse_time_spec("2024-02-29", now).unwrap();
        assert_eq!(parse_time_spec("2024-02-29 00:00:00", now), Ok(midnight));
        assert_eq!(parse_time_spec("2024-02-29T00:00", now), Ok(midnight));
        assert_eq!(
            parse_time_spec("2024-02-29 12:00:00", now),
            Ok(midnight + Duration::from_secs(43_200))
        );
        let utc_midnight = UNIX_EPOCH + Duration::from_secs(1_709_164_800);
        let shift = if midnight >= utc_midnight {
            midnight.duration_since(utc_midnight)
        } else {
            utc_midnight.duration_since(midnight)
        }
        .unwrap();
        assert!(shift <= Duration::from_secs(14 * 3_600), "{shift:?}");
        assert_eq!(
            (shift.as_secs() % 60, shift.subsec_nanos()),
            (0, 0),
            "{shift:?}"
        );
    }

    #[test]
    fn time_spec_rejects_impossible_dates_bad_shapes_and_overflow() {
        let now = UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        for bad in [
            // Dates and times that do not exist.
            "2023-02-29",
            "1900-02-29",
            "2024-02-30",
            "2024-04-31",
            "2024-13-01",
            "2024-00-10",
            "2024-01-00",
            "2024-01-01 24:00:00",
            "2024-01-01T12:60",
            "2024-01-01T12:00:60",
            "1600-01-01",
            // Shapes that are not a date.
            "2024-1-1",
            "2024-01-01T",
            "2024-01-01T12",
            "2024-01-01T12:00:00.",
            "2024-01-01Zjunk",
            "2024-01-01 junk",
            "2024-01-01T12:00:00+15:00",
            "2024-01-01T12:00:00+02:60",
            // Ages without a number, without a unit, or with an unknown one.
            "",
            "   ",
            "30",
            "5 parsecs",
            "ago",
            "m30",
            "-5m",
            "1h ago ago",
            "@",
            "@12x",
            // Values too large to count or to subtract from `now`.
            "99999999999999999999d",
            "18446744073709551615w",
            "9999999999999999y",
            "500000000000d",
        ] {
            assert!(
                parse_time_spec(bad, now).is_err(),
                "{bad:?} must be rejected"
            );
        }
        for good in ["2024-02-29", "2000-02-29", "2024-12-31 23:59:59"] {
            assert!(
                parse_time_spec(good, now).is_ok(),
                "{good:?} must be accepted"
            );
        }
        // The message names what is wrong rather than only showing the expected shape.
        let no_such_day = parse_time_spec("2023-02-29", now).unwrap_err();
        assert!(
            no_such_day.contains("2023-02 has no day 29"),
            "{no_such_day}"
        );
        let no_such_hour = parse_time_spec("2024-01-01 24:00:00", now).unwrap_err();
        assert!(
            no_such_hour.contains("24:00:00 is not a time of day"),
            "{no_such_hour}"
        );
        let no_unit = parse_time_spec("30", now).unwrap_err();
        assert!(no_unit.contains("has no unit"), "{no_unit}");
    }

    #[test]
    fn find_size_filter_rounds_up_to_whole_units() {
        // (spec, sizes in bytes that match, sizes that do not)
        let cases: &[(&str, &[u64], &[u64])] = &[
            ("-1k", &[0], &[1, 1024, 1025]),
            ("1k", &[1, 1024], &[0, 1025]),
            ("+1k", &[1025, 5000], &[0, 1, 1024]),
            ("2", &[513, 1024], &[512, 1025]),
            ("1b", &[1, 512], &[0, 513]),
            ("1025c", &[1025], &[1024, 1026]),
            ("+0c", &[1], &[0]),
            ("2w", &[3, 4], &[2, 5]),
            ("-1M", &[0], &[1, 1 << 20]),
            ("1G", &[1, 1 << 30], &[0, (1 << 30) + 1]),
        ];
        for (spec, matching, other) in cases {
            let filter = SizeFilter::parse(spec).unwrap();
            for len in *matching {
                assert!(filter.matches(*len), "-size {spec} must match {len} bytes");
            }
            for len in *other {
                assert!(
                    !filter.matches(*len),
                    "-size {spec} must not match {len} bytes"
                );
            }
        }
        for bad in [
            "",
            "+",
            "-",
            "k",
            "1x",
            "1kk",
            "1.5k",
            "+-1k",
            "99999999999999999999",
        ] {
            assert!(SizeFilter::parse(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn grep_name_filter_lets_the_last_matching_rule_decide() {
        let filter = |rules: &[(bool, &str)]| NameFilter {
            rules: rules
                .iter()
                .map(|(include, pattern)| (*include, glob::Pattern::new(pattern).unwrap()))
                .collect(),
        };
        // (rules in command-line order, file name, searched?)
        type NameCase<'a> = (&'a [(bool, &'a str)], &'a str, bool);
        let cases: &[NameCase<'_>] = &[
            (&[(true, "*.go")], "a.go", true),
            (&[(true, "*.go")], "b.rs", false),
            (&[(false, "*.go")], "a.go", false),
            (&[(false, "*.go")], "b.rs", true),
            (&[(false, "*.go"), (true, "a.go")], "a.go", true),
            (&[(false, "*.go"), (true, "a.go")], "c.go", false),
            (&[(false, "*.go"), (true, "a.go")], "b.rs", true),
            (&[(true, "*.go"), (false, "*_test.go")], "a.go", true),
            (&[(true, "*.go"), (false, "*_test.go")], "a_test.go", false),
            (&[(true, "*.go"), (false, "*_test.go")], "b.rs", false),
        ];
        for (rules, name, searched) in cases {
            assert_eq!(filter(rules).allows(name), *searched, "{rules:?} on {name}");
        }
    }

    #[test]
    fn file_types_keep_fastsh_names_and_add_user_definitions() {
        // Without `--type-add` the fastsh extension table is used, names lowercased.
        let builtin = build_file_types(&[], &argv(&["RS", "!MD"])).unwrap();
        assert!(matches!(&builtin, FileTypes::Builtin(names) if names == &argv(&["rs", "!md"])));
        assert!(builtin.matches(Path::new("a.rs"), "rs", false));
        assert!(!builtin.matches(Path::new("a.md"), "md", false));

        let keeps = |defs: &[&str], selected: &[&str], file: &str| {
            let types = build_file_types(defs, &argv(selected)).unwrap();
            let ext = file.rsplit('.').next().unwrap().to_ascii_lowercase();
            types.matches(Path::new(file), &ext, false)
        };
        // A user definition selects its own files only.
        assert!(keeps(&["foo:*.foo"], &["foo"], "a.foo"));
        assert!(!keeps(&["foo:*.foo"], &["foo"], "c.rs"));
        // `-T` wins over `-t` whatever the order, as in the fastsh table.
        assert!(!keeps(&["foo:*.foo"], &["rs", "foo", "!foo"], "a.foo"));
        assert!(keeps(&["foo:*.foo"], &["rs", "foo", "!foo"], "c.rs"));
        // An unrelated definition does not change what fastsh's own names match: `py` keeps
        // `.pyw` (not in ripgrep's table) and a bare extension still works as a type.
        assert!(keeps(&["foo:*.foo"], &["py"], "tool.pyw"));
        assert!(keeps(&["foo:*.foo"], &["log"], "run.log"));
        assert!(!keeps(&["foo:*.foo"], &["log"], "run.txt"));
        // A definition may extend an existing name or include other types.
        assert!(keeps(&["py:*.pyx"], &["py"], "fast.pyx"));
        assert!(keeps(
            &["web:*.bar", "both:include:web,rust"],
            &["both"],
            "x.bar"
        ));
        assert!(keeps(
            &["web:*.bar", "both:include:web,rust"],
            &["both"],
            "x.rs"
        ));
        // A defined name is used exactly as typed, even with capitals.
        assert!(keeps(&["Web:*.bar"], &["Web"], "x.bar"));

        for bad in [
            &["nocolon"][..],
            &["a:b:c"],
            &[":*.x"],
            &["x:include:nosuchtype"],
        ] {
            let err = build_file_types(bad, &[]).err().unwrap_or_default();
            assert!(err.contains("invalid --type-add"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn ancestor_ignore_detection_follows_the_git_chain_rules() {
        let base = canonical_temp_dir("ancestor_ignore");
        // `base` holds a `.git`, which ends the `.gitignore` chain there. Only an `.ignore`
        // somewhere above the temp directory could still interfere; on such a machine the
        // "nothing applies" checks cannot be made.
        fs::create_dir_all(base.join(".git").join("info")).unwrap();
        if base
            .ancestors()
            .skip(1)
            .any(|d| d.join(".ignore").is_file())
        {
            let _ = fs::remove_dir_all(&base);
            return;
        }
        let plain = base.join("plain");
        fs::create_dir_all(&plain).unwrap();

        // Nothing above `plain` but an empty repository: no ancestor rule applies.
        assert!(!ancestor_ignore_affects_root(&plain));
        // The repository root's own ignore files are inside the walked tree, not above it...
        fs::write(base.join(".gitignore"), "x\n").unwrap();
        assert!(!ancestor_ignore_affects_root(&base));
        // ...but they are above `plain`: the directory holding `.git` still contributes them.
        assert!(ancestor_ignore_affects_root(&plain));
        fs::remove_file(base.join(".gitignore")).unwrap();
        assert!(!ancestor_ignore_affects_root(&plain));
        let exclude = base.join(".git").join("info").join("exclude");
        fs::write(&exclude, "x\n").unwrap();
        assert!(ancestor_ignore_affects_root(&plain));
        fs::remove_file(&exclude).unwrap();

        // A nested repository ends the chain: `outer/.gitignore` does not reach into `inner`.
        let outer = base.join("outer");
        let inner = outer.join("inner");
        fs::create_dir_all(inner.join(".git")).unwrap();
        fs::create_dir_all(inner.join("sub")).unwrap();
        fs::create_dir_all(outer.join("other")).unwrap();
        fs::write(outer.join(".gitignore"), "x\n").unwrap();
        assert!(!ancestor_ignore_affects_root(&inner));
        assert!(!ancestor_ignore_affects_root(&inner.join("sub")));
        assert!(ancestor_ignore_affects_root(&outer.join("other")));
        // `.ignore` is not a git file: it applies through any number of repositories.
        fs::write(outer.join(".ignore"), "x\n").unwrap();
        assert!(ancestor_ignore_affects_root(&inner));
        assert!(ancestor_ignore_affects_root(&inner.join("sub")));
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn noise_dirs_are_pruned_by_default_whatever_ignore_files_exist() {
        let all = [
            "__pycache__/d.txt",
            "node_modules/pkg/b.txt",
            "src/a.txt",
            "target/c.txt",
        ];
        // Three surroundings that used to decide differently: a bare `.git` in the project,
        // a `.gitignore` one level up, and no ignore context at all.
        for layout in ["git_dir", "ancestor_gitignore", "plain"] {
            let base = canonical_temp_dir(&format!("noise_{layout}"));
            let proj = base.join("proj");
            for rel in all {
                write_file(&proj, rel, "needle\n");
            }
            match layout {
                "git_dir" => fs::create_dir_all(proj.join(".git")).unwrap(),
                "ancestor_gitignore" => {
                    fs::write(base.join(".gitignore"), "unrelated.tmp\n").unwrap()
                }
                _ => {}
            }
            let cwd = proj.to_string_lossy().into_owned();

            let found = run_command("rg -l needle", Some(&cwd), None).await.unwrap();
            assert_eq!(
                sorted_lines(&found.stdout),
                ["src/a.txt"],
                "{layout}: {}",
                found.stderr
            );
            let listed = run_command("fd -t f", Some(&cwd), None).await.unwrap();
            assert_eq!(sorted_lines(&listed.stdout), ["src/a.txt"], "{layout}");
            // The footer still says how to see what was skipped.
            assert!(
                listed.hint.as_deref().unwrap_or("").contains("-HI"),
                "{layout}: {:?}",
                listed.hint
            );

            // Escape hatches: `-u` / `-I`, or naming the directory as a search root.
            let unrestricted = run_command("rg -l -u needle", Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(sorted_lines(&unrestricted.stdout), all, "{layout}");
            let fd_all = run_command("fd -t f -I", Some(&cwd), None).await.unwrap();
            assert_eq!(sorted_lines(&fd_all.stdout), all, "{layout}");
            let explicit = run_command("rg -l needle node_modules", Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(
                sorted_lines(&explicit.stdout),
                ["node_modules/pkg/b.txt"],
                "{layout}"
            );
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[tokio::test]
    async fn rg_replaces_matches_and_still_reads_grep_style_r() {
        let dir = std::env::temp_dir().join(format!("fastsh_rg_replace_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "foo=1 bar=2\nplain\nname: Zoë\n").unwrap();
        std::fs::write(dir.join("pair"), "a a\n").unwrap();
        std::fs::write(dir.join("cr"), "foo=1\r\nfoo=2\r\n").unwrap();
        std::fs::write(dir.join("dollar"), "$$1\n").unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        for (cmd, want) in [
            (r"rg -No '(\w+)=(\d)' -r '$2-$1' a.txt", "1-foo\n2-bar\n"),
            (r"rg -N '(\w+)=(\d)' -r '${2}x$1' a.txt", "1xfoo 2xbar\n"),
            (r"rg -Nor '$v' 'name: (?P<v>\S+)' a.txt", "Zoë\n"),
            (r"rg -No --replace X 'foo|bar' a.txt", "X\nX\n"),
            (r"rg -N --replace='' ' .*' a.txt", "foo=1\nname:\n"),
            (r"cat a.txt | rg -o '(\w+)=' -r '$1' | wc -l", "2\n"),
            (r"rg -c 'foo' -r '$0' a.txt", "1\n"),
            // `-o -c` counts matches, and the notice counts those of the line as it was.
            (r"rg -co --replace X a pair", "2\n"),
            (r"rg -co a pair", "2\n"),
            (r"rg -c a pair", "1\n"),
            (r"rg -N -M 1 --replace aa a pair", "[Omitted long line with 2 matches]\n"),
            (r"rg -N -M 2 --replace X -A 1 foo cr | wc -c", "70\n"),
            // The line endings of the file stay: the output often replaces it.
            (r"rg -N --replace X foo cr | wc -c", "10\n"),
            (r"rg -N --replace X foo cr > new; wc -c < new", "10\n"),
            // `$$` is a plain dollar, so this `-r` names no group and walks folders.
            (r"rg -NF -r '$$1' dollar pair", "dollar:$$1\n"),
            (r"rg -NF --replace '$$x' '$$1' dollar", "$x\n"),
            // `-r` as `grep` users write it keeps walking folders.
            (r"rg -rN plain .", "a.txt:plain\n"),
            (r"rg -Nr plain .", "a.txt:plain\n"),
        ] {
            let run = crate::shell::run_command(cmd, Some(&cwd), Some(20_000)).await.unwrap();
            let out = run.stdout.replace(".\\", "").replace("./", "");
            assert_eq!(out, want, "{cmd}: {}", run.stderr);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn an_ignore_file_above_the_root_is_reread_on_every_walk() {
        let base = canonical_temp_dir("ancestor_cache");
        let proj = base.join("proj");
        write_file(&proj, "keep.txt", "needle\n");
        write_file(&proj, "skipme.txt", "needle\n");
        fs::write(base.join(".gitignore"), "skipme.txt\n").unwrap();
        assert!(ancestor_ignore_affects_root(&proj));
        let cwd = proj.to_string_lossy().into_owned();

        // The directory watcher only sees `proj`, so a cached tree would keep answering from
        // the old `base/.gitignore`. Every walk has to reflect the file as it is now.
        for cmd in ["rg --files", "fd -t f", "rg -l needle"] {
            fs::write(base.join(".gitignore"), "skipme.txt\n").unwrap();
            let before = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(
                sorted_lines(&before.stdout),
                ["keep.txt"],
                "{cmd}: {}",
                before.stderr
            );
            fs::write(base.join(".gitignore"), "keep.txt\n").unwrap();
            let after = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(
                sorted_lines(&after.stdout),
                ["skipme.txt"],
                "{cmd}: {}",
                after.stderr
            );
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn linked_worktree_rechecks_the_common_exclude_file() {
        let base = canonical_temp_dir("linked_exclude");
        let work = base.join("work");
        let git = base.join("main/.git/worktrees/work");
        let exclude = base.join("main/.git/info/exclude");
        fs::create_dir_all(&git).unwrap();
        fs::create_dir_all(exclude.parent().unwrap()).unwrap();
        fs::create_dir_all(work.join("src")).unwrap();
        fs::write(work.join(".git"), format!("gitdir: {}\n", git.display())).unwrap();
        fs::write(git.join("commondir"), "../..\n").unwrap();
        fs::write(work.join("src/x"), "x").unwrap();
        fs::write(work.join("src/y"), "y").unwrap();
        let cwd = work.to_string_lossy();
        for (ignore, want) in [("x\n", "src/y"), ("y\n", "src/x")] {
            fs::write(&exclude, ignore).unwrap();
            let r = run_command("rg --files src", Some(&cwd), None)
                .await
                .unwrap();
            assert_eq!(sorted_lines(&r.stdout), [want]);
        }
        workspace_cache::global().unwatch_root(&work);
        fs::remove_dir_all(&base).unwrap();
    }

    #[tokio::test]
    async fn restored_ignore_timestamps_do_not_hide_changed_rules() {
        let base = canonical_temp_dir("restored_ignore");
        let dir = base.join("child");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x"), "x").unwrap();
        fs::write(dir.join("y"), "y").unwrap();
        let rule = base.join(".ignore");
        let cwd = dir.to_string_lossy();
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_650_000_000);
        for (ignore, want) in [("x\n", "y"), ("y\n", "x")] {
            fs::write(&rule, ignore).unwrap();
            fs::File::options()
                .write(true)
                .open(&rule)
                .unwrap()
                .set_modified(old)
                .unwrap();
            let r = run_command("rg --files", Some(&cwd), None).await.unwrap();
            assert_eq!(sorted_lines(&r.stdout), [want]);
        }
        workspace_cache::global().unwatch_root(&dir);
        fs::remove_dir_all(&base).unwrap();
    }

    #[tokio::test]
    async fn trees_below_an_unchanged_outside_ignore_file_are_served_from_the_cache() {
        let base = canonical_temp_dir("ancestor_hit");
        let proj = base.join("proj");
        write_file(&proj, "keep.txt", "needle\n");
        write_file(&proj, "skipme.txt", "needle\n");
        fs::write(base.join(".gitignore"), "skipme.txt\n").unwrap();
        let cwd = proj.to_string_lossy().into_owned();
        let cache = workspace_cache::global();
        let cached = || cache.get_tree(&proj, false, false, None);
        for _ in 0..2 {
            let r = run_command("rg --files", Some(&cwd), None).await.unwrap();
            assert_eq!(sorted_lines(&r.stdout), ["keep.txt"], "{}", r.stderr);
        }
        if cache.is_enabled() {
            let tree = cached().expect("tree below a stable .gitignore is cached");
            // Same length and possibly the same timestamp: only the content differs.
            fs::write(base.join(".gitignore"), "nomatch.tx\n").unwrap();
            assert!(cached_trees_match_outside_ignore_rules(&proj));
            assert!(
                cached().is_none(),
                "tree built under the old rules is still served"
            );
            let r = run_command("rg --files", Some(&cwd), None).await.unwrap();
            assert_eq!(
                sorted_lines(&r.stdout),
                ["keep.txt", "skipme.txt"],
                "{}",
                r.stderr
            );
            assert!(!cached().is_some_and(|t| std::sync::Arc::ptr_eq(&t, &tree)));
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn find_and_fd_report_missing_roots_and_still_search_the_rest() {
        let dir = canonical_temp_dir("missing_root");
        write_file(&dir, "a.txt", "x");
        let cwd = dir.to_string_lossy().into_owned();

        let lone = run_command("find nonexist", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(lone.exit_code, 1, "{}", lone.stderr);
        assert!(lone.stdout.is_empty(), "{}", lone.stdout);
        assert!(
            lone.stderr
                .contains("find: 'nonexist': No such file or directory"),
            "{}",
            lone.stderr
        );

        let mixed = run_command("find nonexist1 . nonexist2 -name a.txt", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(mixed.exit_code, 1, "{}", mixed.stderr);
        assert_eq!(mixed.stdout, "./a.txt\n");
        assert!(
            mixed.stderr.contains("nonexist1") && mixed.stderr.contains("nonexist2"),
            "{}",
            mixed.stderr
        );

        let control = run_command("find . -name a.txt", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(
            (control.exit_code, control.stdout.as_str()),
            (0, "./a.txt\n"),
            "{}",
            control.stderr
        );
        assert!(control.stderr.is_empty(), "{}", control.stderr);

        // Leaving the `--root` fence is still a hard failure, not a "missing path" note.
        let fenced =
            crate::shell::run_command_with_root("find .. nonexist", Some(&cwd), None, Some(&dir))
                .await
                .unwrap();
        assert_eq!(fenced.exit_code, 1, "{}", fenced.stderr);
        assert!(fenced.stdout.is_empty(), "{}", fenced.stdout);
        assert!(
            fenced.stderr.contains("blocked by --root"),
            "{}",
            fenced.stderr
        );

        // `fd`: both missing paths are named, the existing one is searched, exit code 1.
        let ctx = test_ctx();
        let (code, out, err) =
            run_fd_full_sync(&argv(&["a", "nonexist1", ".", "nonexist2"]), &dir, &ctx).unwrap();
        assert_eq!((code, out.as_str()), (1, "a.txt\n"), "{err}");
        assert_eq!(
            err,
            "fd: 'nonexist1': No such file or directory\nfd: 'nonexist2': No such file or directory\n"
        );
        let (code, out, err) = run_fd_full_sync(&argv(&["a", "nonexist"]), &dir, &ctx).unwrap();
        assert_eq!((code, out.as_str()), (1, ""), "{err}");
        assert_eq!(err, "fd: 'nonexist': No such file or directory\n");
        let (code, out, err) = run_fd_full_sync(&argv(&["a"]), &dir, &ctx).unwrap();
        assert_eq!((code, out.as_str(), err.as_str()), (0, "a.txt\n", ""));

        // The text-only wrapper has no stderr to return: the message moves to the footer hint.
        let hint_ctx = test_ctx();
        let (code, out) = run_fd_sync(&argv(&["a", ".", "nonexist"]), &dir, &hint_ctx).unwrap();
        assert_eq!((code, out.as_str()), (1, "a.txt\n"));
        let hint = hint_ctx.stats.meta.lock().hint.clone().unwrap_or_default();
        assert!(
            hint.contains("fd: 'nonexist': No such file or directory"),
            "{hint}"
        );

        // Through the shell the message arrives on stderr or in the hint, depending on which
        // of the two entry points the dispatcher uses; it is never dropped.
        let shell_fd = run_command("fd a . nonexist", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(
            (shell_fd.exit_code, shell_fd.stdout.as_str()),
            (1, "a.txt\n"),
            "{}",
            shell_fd.stderr
        );
        let reported = format!(
            "{}{}",
            shell_fd.stderr,
            shell_fd.hint.as_deref().unwrap_or("")
        );
        assert!(
            reported.contains("'nonexist': No such file or directory"),
            "{reported}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn find_and_fd_report_unreadable_directories_and_keep_their_matches() {
        /// Restores the ACL and removes the tree even when an assertion below panics.
        struct DeniedDir {
            base: PathBuf,
            denied: PathBuf,
            acl_applied: bool,
        }
        impl DeniedDir {
            fn icacls(&self, args: &[&str]) -> bool {
                std::process::Command::new("icacls.exe")
                    .arg(&self.denied)
                    .args(args)
                    .output()
                    .is_ok_and(|o| o.status.success())
            }
        }
        impl Drop for DeniedDir {
            fn drop(&mut self) {
                if self.acl_applied {
                    let _ = self.icacls(&["/remove:d", "*S-1-1-0"]);
                }
                let _ = fs::remove_dir_all(&self.base);
            }
        }

        let base = canonical_temp_dir("walk_denied");
        let mut guard = DeniedDir {
            denied: base.join("denied"),
            base,
            acl_applied: false,
        };
        write_file(&guard.base, "a.txt", "x");
        write_file(&guard.base, "denied/hidden.txt", "x");
        // Deny "list folder" to Everyone; skip quietly where the volume has no ACLs.
        if !guard.icacls(&["/deny", "*S-1-1-0:(RD)"]) {
            return;
        }
        guard.acl_applied = true;
        let cwd = guard.base.to_string_lossy().into_owned();

        let found = run_command("find . -name '*.txt'", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(found.exit_code, 1, "{}", found.stderr);
        assert_eq!(found.stdout, "./a.txt\n");
        assert!(
            found.stderr.starts_with("find: ") && found.stderr.contains("denied"),
            "{}",
            found.stderr
        );

        let ctx = test_ctx();
        let (code, out, err) = run_fd_full_sync(&argv(&["-I", "txt"]), &guard.base, &ctx).unwrap();
        assert_eq!((code, out.as_str()), (1, "a.txt\n"), "{err}");
        assert!(err.starts_with("fd: ") && err.contains("denied"), "{err}");
    }

    #[tokio::test]
    async fn replay_parent_operands_are_readable_from_cwd() {
        let dir = temp_dir("parent_paths");
        write_file(&dir, "q/g.txt", "alpha\n");
        fs::create_dir(dir.join("s")).unwrap();
        let cwd = dir.join("s").to_string_lossy().into_owned();
        for (cmd, want) in [
            ("rg a ..", "../q/g.txt:1:alpha\n"),
            ("fd g.txt ..", "../q/g.txt\n"),
            ("grep -rn a ../q", "../q/g.txt:1:alpha\n"),
            ("find ../q -name '*.txt'", "../q/g.txt\n"),
            ("rg --files ../q", "../q/g.txt\n"),
            ("rg -l a ../q", "../q/g.txt\n"),
            ("rg -l a ../s/../q", "../s/../q/g.txt\n"),
            ("rg --counts -e a ../q", "a\t1\n"),
            ("ls ../q", "g.txt\n"),
            ("cat ../q/g.txt", "alpha\n"),
        ] {
            for _ in 0..2 {
                let r = run_command(cmd, Some(&cwd), None).await.unwrap();
                assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
                assert_eq!(r.stdout, want, "{cmd}");
            }
        }
        let q = dir.join("q").to_string_lossy().replace('\\', "/");
        for cmd in ["rg -l a . ..", "rg --files . ..", "fd g.txt . .."] {
            let r = run_command(cmd, Some(&q), None).await.unwrap();
            assert_eq!(r.stdout, "../q/g.txt\ng.txt\n", "{cmd}");
        }
        let r = run_command(&format!("rg -l a '{q}'"), Some(&q), None)
            .await
            .unwrap();
        assert_eq!(r.stdout, format!("{q}/g.txt\n"));
        let r = run_command("rg -l a ../q | xargs cat", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r.stdout, "alpha\n", "{}", r.stderr);
        workspace_cache::global().unwatch_root(&dir.join("q"));
        workspace_cache::global().unwatch_root(&dir);
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn grep_list_preserves_dotted_paths_without_changing_rg() {
        let dir = temp_dir("grep_dot");
        write_file(&dir, "sub/x.txt", "TEXT\n");
        let cwd = dir.to_string_lossy();
        for (cmd, want) in [
            ("grep -rl TEXT .", "./sub/x.txt\n"),
            ("grep -rl TEXT .", "./sub/x.txt\n"),
            ("grep -l TEXT ./sub/x.txt", "./sub/x.txt\n"),
            ("grep -rl TEXT ./sub", "./sub/x.txt\n"),
            ("grep -rl TEXT sub", "sub/x.txt\n"),
            ("rg -l TEXT .", "sub/x.txt\n"),
        ] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(r.stdout, want, "{cmd}");
        }
        workspace_cache::global().unwatch_root(&dir);
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn find_preserves_each_dotted_start_point() {
        let dir = temp_dir("find_prefix");
        write_file(&dir, "sub/nested/file", "ok");
        write_file(&dir, "other/file", "ok");
        let cwd = dir.to_string_lossy();
        for (cmd, want) in [
            ("find . -name file", "./other/file\n./sub/nested/file\n"),
            ("find ./sub -maxdepth 1", "./sub\n./sub/nested\n"),
            (
                "find ./sub other -type f",
                "./sub/nested/file\nother/file\n",
            ),
            ("find sub -type f", "sub/nested/file\n"),
            ("find ./sub -type f -exec echo {} +", "./sub/nested/file\n"),
        ] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(r.stdout, want, "{cmd}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn find_supports_or_and_grouping_parentheses() {
        let dir = temp_dir("find_or_group");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.jsonl"), "{\"id\":1}\n").unwrap();
        std::fs::write(dir.join("b.txt"), "hello\n").unwrap();
        std::fs::write(dir.join("c.log"), "skip\n").unwrap();
        std::fs::write(dir.join("sub").join("deep.txt"), "deep\n").unwrap();
        std::fs::write(dir.join("sub").join("my.mcp.json"), "{}\n").unwrap();
        std::fs::write(dir.join("sub").join("fastsh.rs"), "fn main(){}\n").unwrap();
        let cwd = dir.to_string_lossy().into_owned();

        // Issue #245 example 1: -maxdepth 1 with -o
        let r1 = run_command(
            "find . -maxdepth 1 -name '*.jsonl' -o -name '*.txt'",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r1.exit_code, 0, "stderr: {}", r1.stderr);
        assert_eq!(sorted_lines(&r1.stdout), vec!["a.jsonl", "b.txt"]);

        // Issue #245 example 2: grouped \( ... -o ... \)
        let r2 = run_command(
            r#"find . -maxdepth 2 -type f \( -name '*.mcp*' -o -name '*fastsh*' \)"#,
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r2.exit_code, 0, "stderr: {}", r2.stderr);
        assert_eq!(
            sorted_lines(&r2.stdout),
            vec!["sub/fastsh.rs", "sub/my.mcp.json"]
        );

        // Precedence: AND binds tighter than OR, plus `-or` alias and implicit `.` before `(`
        let r3 = run_command(
            r#"find \( -type f -name '*.jsonl' -or -type d -name 'sub' \)"#,
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r3.exit_code, 0, "stderr: {}", r3.stderr);
        assert_eq!(sorted_lines(&r3.stdout), vec!["a.jsonl", "sub"]);

        // Negated group: ! \( ... -o ... \)
        let r4 = run_command(
            r#"find . -maxdepth 1 -type f ! \( -name '*.log' -o -name '*.txt' \)"#,
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r4.exit_code, 0, "stderr: {}", r4.stderr);
        assert_eq!(sorted_lines(&r4.stdout), vec!["a.jsonl"]);

        // Grouped -o combined with trailing top-level action (-exec)
        let r5 = run_command(
            r#"find . -maxdepth 1 \( -name '*.jsonl' -o -name '*.txt' \) -exec echo hit:{} \;"#,
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r5.exit_code, 0, "stderr: {}", r5.stderr);
        assert_eq!(
            sorted_lines(&r5.stdout),
            vec!["hit:./a.jsonl", "hit:./b.txt"]
        );

        // Unmatched parentheses fail cleanly.
        let r_bad = run_command(r#"find . \( -name '*.txt'"#, Some(&cwd), None)
            .await
            .unwrap();
        assert_ne!(r_bad.exit_code, 0, "expected error for unmatched '('");

        // Actions combined with ungrouped top-level `-o` or inside `(...)` defer to external find.
        let argv = |s: &[&str]| s.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        assert!(
            check_find_unsupported_expr(&argv(&[".", "-name", "*.a", "-o", "-name", "*.b"]))
                .is_none()
        );
        assert!(
            check_find_unsupported_expr(&argv(&[
                ".", "(", "-name", "*.a", "-o", "-name", "*.b", ")", "-print0"
            ]))
            .is_none()
        );
        assert!(
            check_find_unsupported_expr(&argv(&[
                ".", "-name", "*.a", "-o", "-name", "*.b", "-print"
            ]))
            .is_some()
        );
        assert!(
            check_find_unsupported_expr(&argv(&[".", "(", "-name", "*.a", "-print", ")"]))
                .is_some()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_with_or_or_parentheses_selects_what_gnu_find_selects() {
        let dir = temp_dir("find_like_gnu").join("fastsh");
        for file in ["a.txt", "b.txt", "c.log", "sub/x.md", "big/x.tmp"] {
            write_file(&dir, file, "");
        }
        // Enough entries for Windows to report a size for the folder itself.
        for i in 0..60 {
            write_file(&dir, &format!("big/f{i}.md"), "");
        }
        let run = |expr: &str| {
            let args = argv(&expr.split(' ').collect::<Vec<_>>());
            assert_eq!(check_find_unsupported_expr(&args), None, "{expr}");
            let (code, out, _) = run_find_sync(&args, &dir, &HashMap::new(), &test_ctx()).unwrap();
            (code, out.lines().collect::<Vec<_>>().join(" "))
        };
        for (expr, expected) in [
            ("big ( -size +1k -o -name *.tmp )", "big/x.tmp"),
            ("big -maxdepth 0 -size 0", "big"),
            (". ( -path sub/* -o -name *.log )", "./c.log"),
            (". ( -path ./sub/* -o -name *.log )", "./c.log ./sub/x.md"),
            (". -maxdepth 2 ( -name *.mcp* -o -name *fastsh* )", ""),
            // The start point keeps its typed name in plain expressions too.
            (". -name *fastsh*", ""),
            (". -maxdepth 0 -name .", "."),
            ("sub/ -maxdepth 0 -name sub", "sub"),
        ] {
            assert_eq!(run(expr), (0, expected.to_string()), "{expr}");
        }
        // What the built-in reads differently goes to the real `find`, and never runs here.
        for test in [
            "-name [^a]*.txt",
            r"-name \[id\]*",
            "-name [[:digit:]]*",
            "-iname **.txt",
            "-path ./[a",
            "-newermt yesterday",
            "-newermt 2h",
        ] {
            let grouped = argv(&format!(". ( {test} -o -name *.log )").split(' ').collect::<Vec<_>>());
            assert!(check_find_unsupported_expr(&grouped).is_some(), "{test}");
            assert!(run_find_sync(&grouped, &dir, &HashMap::new(), &test_ctx()).is_err());
        }
        for expr in [
            ". ( -name a.txt ) -exec echo {} ;",
            ". ( -name a.txt ) -exec echo {} +",
            "sub/ ( -name a.txt )",
        ] {
            let args = argv(&expr.split(' ').collect::<Vec<_>>());
            assert!(check_find_unsupported_expr(&args).is_some(), "{expr}");
            assert!(run_find_sync(&args, &dir, &HashMap::new(), &test_ctx()).is_err());
        }
        // Parentheses and `-o` that belong to a command or a value do not count.
        for expr in [
            ". -name [^a]* -exec grep -o ( {} ;",
            ". -name ( -newermt 2h",
        ] {
            let args = argv(&expr.split(' ').collect::<Vec<_>>());
            assert_eq!(check_find_unsupported_expr(&args), None, "{expr}");
        }

        // Deep nesting is an error, not a stack overflow.
        for (open, close) in [("( ", " )"), ("! ", "")] {
            let expr = format!(". {}-type f{}", open.repeat(5000), close.repeat(5000));
            let args = argv(&expr.split(' ').collect::<Vec<_>>());
            let err = run_find_sync(&args, &dir, &HashMap::new(), &test_ctx()).unwrap_err();
            assert!(err.contains("nested too deeply"), "{err}");
        }
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[tokio::test]
    async fn find_path_patterns_with_a_leading_dot_slash_match_and_keep_it() {
        let dir = temp_dir("find_path");
        write_file(&dir, "src/lib.rs", "x");
        write_file(&dir, "other.txt", "x");
        let cwd = dir.to_string_lossy().into_owned();
        for (cmd, expected) in [
            // A `./` pattern on the `.` start point matches and is echoed in the same form.
            ("find . -maxdepth 1 -path './src*'", "./src\n"),
            ("find . -path './src/*'", "./src/lib.rs\n"),
            ("find . -maxdepth 1 -not -path './src*'", ".\n./other.txt\n"),
            // A plain pattern still matches next to a `./` one.
            ("find . -path './src/*' -path 'src/*.rs'", "./src/lib.rs\n"),
            // The start point controls the spelling independently of the pattern.
            ("find . -maxdepth 1 -path 'src*'", "./src\n"),
            ("find src -maxdepth 1 -path 'src*'", "src\nsrc/lib.rs\n"),
            ("find . -name lib.rs", "./src/lib.rs\n"),
            // GNU find would print `src/...` here, which a `./` pattern cannot match.
            ("find src -path './src*'", ""),
        ] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(r.stdout, expected, "{cmd}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn find_size_and_newermt_and_fd_changed_within_filter_on_metadata() {
        let dir = temp_dir("find_meta");
        fs::write(dir.join("empty"), "").unwrap();
        fs::write(dir.join("one"), "x").unwrap();
        fs::write(dir.join("kb"), vec![b'x'; 1024]).unwrap();
        fs::write(dir.join("big"), vec![b'x'; 1025]).unwrap();
        // `one` was last modified at 2001-01-01T00:00:00Z; the others just now.
        let year_2001 = UNIX_EPOCH + Duration::from_secs(978_307_200);
        let one = fs::OpenOptions::new()
            .write(true)
            .open(dir.join("one"))
            .unwrap();
        one.set_modified(year_2001).unwrap();
        drop(one);
        let cwd = dir.to_string_lossy().into_owned();

        for (cmd, expected) in [
            ("find . -type f -size -1k", "empty"),
            ("find . -type f -size 1k", "kb one"),
            ("find . -type f -size +1k", "big"),
            ("find . -type f -size +0c", "big kb one"),
            ("find . -type f -size 1025c", "big"),
            ("find . -type f -not -size +0c", "empty"),
            ("find . -type f -size +0c -not -size +1k", "kb one"),
            ("find . -type f -newermt 2010-01-01", "big empty kb"),
            ("find . -type f -not -newermt 2010-01-01", "one"),
            ("find . -type f -newermt '1 hour ago'", "big empty kb"),
            (
                "find . -type f -newermt 2000-06-01T00:00:00Z",
                "big empty kb one",
            ),
            // `-newermt` is strict: a file modified exactly then is not newer.
            (
                "find . -type f -newermt 2001-01-01T00:00:00Z",
                "big empty kb",
            ),
            ("find . -type f -newermt @978307199", "big empty kb one"),
            ("fd -t f --changed-within=1h", "big empty kb"),
            ("fd -t f --change-newer-than=2010-01-01", "big empty kb"),
            ("fd -t f --newer='2 days ago'", "big empty kb"),
            // `--changed-within` includes the instant itself.
            (
                "fd -t f --changed-within=2001-01-01T00:00:00Z",
                "big empty kb one",
            ),
            (
                "fd -t f --changed-within=2001-01-01T00:00:01Z",
                "big empty kb",
            ),
        ] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(sorted_lines(&r.stdout).join(" "), expected, "{cmd}");
        }
        for (cmd, complaint) in [
            ("find . -newermt 2023-02-29", "2023-02 has no day 29"),
            ("find . -newermt nonsense", "invalid -newermt"),
            ("find . -size 1x", "invalid -size '1x'"),
            ("fd --changed-within=2023-02-29", "2023-02 has no day 29"),
            ("fd --changed-within=99999999999999999999d", "invalid time"),
        ] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(r.exit_code, 2, "{cmd}: {}", r.stdout);
            assert!(r.stderr.contains(complaint), "{cmd}: {}", r.stderr);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn find_print0_keeps_spaced_paths_when_fd_needs_the_native_shell() {
        let dir = temp_dir("find_print0");
        write_file(&dir, "a b.foo", "first\n");
        write_file(&dir, "c.foo", "next\nlast\n");
        let names = argv(&[".", "-name", "*.foo", "-print0"]);
        let raw = run_find_raw_sync(&names, &dir, &HashMap::new(), &test_ctx()).unwrap();
        assert_eq!(raw.stdout, b"./a b.foo\0./c.foo\0");
        let cmd = "fd -e foo | wc -l; find . -name '*.foo' -print0 | xargs -0 wc -l";
        let r = run_command(cmd, Some(&dir.to_string_lossy()), None)
            .await
            .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert!(
            r.stderr.is_empty() && r.stdout.trim_end().ends_with("3 total"),
            "{r:?}"
        );
        assert!(check_find_unsupported_expr(&argv(&[".", "-print0", "-name", "*.foo"])).is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn find_exec_passes_command_output_through_as_raw_bytes() {
        let dir = canonical_temp_dir("find_exec_raw");
        // Neither valid UTF-8 nor text: any decode/re-encode round trip would change it.
        let payload: &[u8] = &[0xff, 0x00, 0xfe, b'\n', 0x80, 0x81];
        fs::write(dir.join("a.bin"), payload).unwrap();
        fs::write(dir.join("b.bin"), payload).unwrap();
        let env = HashMap::new();
        let ctx = test_ctx();
        for terminator in [";", "+"] {
            let args = argv(&[".", "-name", "*.bin", "-exec", "cat", "{}", terminator]);
            let found = run_find_raw_sync(&args, &dir, &env, &ctx).unwrap();
            assert_eq!(found.code, 0, "{}", String::from_utf8_lossy(&found.stderr));
            assert_eq!(
                found.stdout,
                [payload, payload].concat(),
                "-exec ... {terminator}"
            );
            assert!(found.stderr.is_empty() && !found.external);
        }

        // A missing start point makes the run exit 1; the command still ran for the rest.
        let args = argv(&["nonexist", ".", "-name", "a.bin", "-exec", "cat", "{}", ";"]);
        let found = run_find_raw_sync(&args, &dir, &env, &ctx).unwrap();
        assert_eq!(found.code, 1);
        assert_eq!(found.stdout, payload);
        assert_eq!(
            String::from_utf8_lossy(&found.stderr),
            "find: 'nonexist': No such file or directory\n"
        );
        // With nothing to run the command on, the root error is still the result.
        let args = argv(&["nonexist", "-exec", "cat", "{}", ";"]);
        let found = run_find_raw_sync(&args, &dir, &env, &ctx).unwrap();
        assert_eq!((found.code, found.stdout.len()), (1, 0));
        assert!(!found.stderr.is_empty());

        // The text wrapper keeps exit code, listing and messages.
        let (code, out, err) = run_find_sync(
            &argv(&["nonexist", ".", "-name", "a.bin"]),
            &dir,
            &env,
            &ctx,
        )
        .unwrap();
        assert_eq!((code, out.as_str()), (1, "./a.bin\n"));
        assert!(err.contains("find: 'nonexist'"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_with_more_after_an_action_is_left_to_the_real_program() {
        let dir = canonical_temp_dir("find_actions");
        write_file(&dir, "a", "X\n");
        write_file(&dir, "sub/b", "o\n");
        let find = |expr: &str| {
            let args: Vec<String> = expr.split(' ').map(str::to_string).collect();
            let ran = run_find_raw_sync(&args, &dir, &HashMap::new(), &test_ctx());
            (check_find_unsupported_expr(&args), ran)
        };
        for expr in [
            ". -type f -exec grep -q X {} ; -exec rm {} ;",
            ". -type f ! -exec grep -q X {} ; -exec rm {} ;",
            ". -type f -exec grep -l X {} ; -exec rm {} +",
            ". -type f -exec rm {} + -exec echo {} ;",
            ". -type f -exec rm {} ; -name none",
            ". -type f -exec grep -q X {} ; -print",
            ". -type f -exec grep -q X {} ; -print0",
            ". -type f -print -exec rm {} ;",
            ". -print -name a",
            ". -type p -exec rm {} ;",
            ". -type f,p -exec rm {} ;",
            ". -type fd -exec rm {} ;",
        ] {
            let (reason, ran) = find(expr);
            assert!(reason.is_some() && ran.is_err(), "{expr}: {reason:?}");
            assert!(dir.join("a").exists() && dir.join("sub/b").exists(), "{expr}");
        }
        for (expr, stdout) in [
            (". -type f -exec cat {} ;", "X\no\n"),
            (". -type f -exec cat {} +", "X\no\n"),
            (". -name a -a -print", "./a\n"),
            (". -name a -print0", "./a\0"),
            // Every `-type` counts, not only the last one.
            (". ! -type d ! -type f", ""),
            (". ! -type d ! -type l -exec echo {} ;", "./a\n./sub/b\n"),
            (". -type f -type d", ""),
            (". -type f,d", ".\n./a\n./sub\n./sub/b\n"),
            (". ! -type f,l", ".\n./sub\n"),
        ] {
            let (reason, ran) = find(expr);
            assert_eq!(reason, None, "{expr}");
            assert_eq!(String::from_utf8(ran.unwrap().stdout).unwrap(), stdout, "{expr}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rg_type_add_defines_types_for_search_file_listing_and_counts() {
        let dir = canonical_temp_dir("type_add");
        for rel in ["a.foo", "b.bar", "c.rs", "sub/d.foo"] {
            write_file(&dir, rel, "needle\n");
        }
        let foo = "--type-add=foo:*.foo";
        // (arguments, files found)
        let cases: &[(&[&str], &str)] = &[
            (
                &["-l", "--type-add", "foo:*.foo", "-t", "foo", "needle"],
                "a.foo sub/d.foo",
            ),
            (&["-l", foo, "-tfoo", "needle"], "a.foo sub/d.foo"),
            (&["-l", foo, "--type=foo", "needle"], "a.foo sub/d.foo"),
            (&["-l", foo, "-T", "foo", "needle"], "b.bar c.rs"),
            (
                &[
                    "-l",
                    foo,
                    "--type-add=bar:*.bar",
                    "-t",
                    "foo",
                    "-t",
                    "bar",
                    "needle",
                ],
                "a.foo b.bar sub/d.foo",
            ),
            (
                &[
                    "-l",
                    foo,
                    "--type-add=both:include:foo,rust",
                    "-t",
                    "both",
                    "needle",
                ],
                "a.foo c.rs sub/d.foo",
            ),
            // fastsh's own short names and bare extensions keep working next to a definition.
            (&["-l", foo, "-t", "rs", "needle"], "c.rs"),
            (&["-l", foo, "-t", "bar", "needle"], "b.bar"),
            // A definition that is never selected changes nothing.
            (&["-l", foo, "needle"], "a.foo b.bar c.rs sub/d.foo"),
            (&["--files", foo, "-t", "foo"], "a.foo sub/d.foo"),
        ];
        // Twice: the first walk reads the disk, a repeat may be answered from the cached tree.
        for pass in ["first walk", "repeat walk"] {
            for (args, expected) in cases {
                let (code, out, err) = search(true, args, &dir);
                assert_eq!(code, 0, "{pass} {args:?}: {err}");
                assert_eq!(sorted_lines(&out).join(" "), *expected, "{pass} {args:?}");
            }
            let (code, out, err) = search(true, &["--counts", foo, "-t", "foo", "needle"], &dir);
            assert_eq!((code, out.as_str()), (0, "needle\t2\n"), "{pass}: {err}");
        }

        // A malformed definition is a usage error; an unknown type name matches no file.
        for bad in ["nocolon", "a:b:c", "x:include:nosuchtype"] {
            let (code, out, err) = search(true, &["-l", "--type-add", bad, "needle"], &dir);
            assert_eq!((code, out.as_str()), (2, ""), "{bad}");
            assert!(
                err.contains(&format!("rg: invalid --type-add '{bad}'")),
                "{bad}: {err}"
            );
        }
        let (code, out, err) = search(true, &["-l", foo, "-t", "nosuchtype", "needle"], &dir);
        assert_eq!((code, out.as_str(), err.as_str()), (1, "", ""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rg_multiline_and_dotall_work_across_files_and_stdin() {
        let dir = temp_dir("rg_multiline");
        let jsx = "<div>\n  <Button id=\"save\">\n    <Icon name=\"check\" />\n  </Button>\n</div>\n";
        std::fs::write(dir.join("app.tsx"), jsx).unwrap();
        std::fs::write(dir.join("crlf.tsx"), jsx.replace('\n', "\r\n")).unwrap();
        let cwd = dir.to_string_lossy().into_owned();

        // Cross-line regex with -U / --multiline on LF and CRLF files.
        let r = run_command(
            r#"rg -n -U '<Button[^>]*>[\s\S]{0,120}<Icon\b' app.tsx"#,
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "stderr: {}", r.stderr);
        assert_eq!(
            r.stdout,
            "2:  <Button id=\"save\">\n3:    <Icon name=\"check\" />\n"
        );

        let r_crlf = run_command(
            r#"rg -n --multiline '<Button[^>]*>[\s\S]{0,120}<Icon\b' crlf.tsx"#,
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_crlf.exit_code, 0, "stderr: {}", r_crlf.stderr);
        assert_eq!(
            r_crlf.stdout,
            "2:  <Button id=\"save\">\n3:    <Icon name=\"check\" />\n"
        );

        // Directory walk finds both files with per-line filename + line-number prefixes.
        let r_dir = run_command(
            r#"rg -n -U '<Button[^>]*>[\s\S]{0,120}<Icon\b' ."#,
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_dir.exit_code, 0, "stderr: {}", r_dir.stderr);
        assert!(r_dir.stdout.contains("app.tsx:2:  <Button id=\"save\">\n"));
        assert!(r_dir.stdout.contains("app.tsx:3:    <Icon name=\"check\" />\n"));
        assert!(r_dir.stdout.contains("crlf.tsx:2:  <Button id=\"save\">\n"));
        assert!(r_dir.stdout.contains("crlf.tsx:3:    <Icon name=\"check\" />\n"));

        // Without --multiline-dotall, `.` does not match `\n`.
        let r_no_dotall = run_command("rg -U 'Button.*Icon' app.tsx", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r_no_dotall.exit_code, 1, "stdout: {}", r_no_dotall.stdout);

        // With --multiline-dotall, `.` matches across `\n`.
        let r_dotall = run_command(
            "rg -n -U --multiline-dotall 'Button.*Icon' app.tsx",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_dotall.exit_code, 0, "stderr: {}", r_dotall.stderr);
        assert_eq!(
            r_dotall.stdout,
            "2:  <Button id=\"save\">\n3:    <Icon name=\"check\" />\n"
        );

        // --no-multiline and --no-multiline-dotall override earlier flags.
        let r_override = run_command(
            "rg -U --multiline-dotall --no-multiline-dotall 'Button.*Icon' app.tsx",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_override.exit_code, 1);

        let r_off = run_command(
            r#"rg -U --no-multiline 'Button[^>]*>\n' app.tsx"#,
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_off.exit_code, 2);

        std::fs::write(dir.join("pairs.txt"), "a\nb\na\nb\n").unwrap();
        // A match that ends in the line's newline is still printed by -o.
        let r_eol = run_command(r"rg -U -n -o 'b\n' pairs.txt", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r_eol.stdout, "2:b\n4:b\n", "stderr: {}", r_eol.stderr);

        // ripgrep applies these to whole matches, so the real one runs them.
        for flag in ["-A1", "-B1", "-C1", "-c", "-v", "-M9", "-m1", "--replace=X"] {
            let args = argv(&["-U", flag, "a", "pairs.txt"]);
            let why = super::super::exec::check_unsupported_flag_for_fallback("rg", &args);
            assert!(why.is_some_and(|why| why.contains("-U and")), "{flag}");
            assert!(run_search_sync(true, &args, &dir, false, None, None, &test_ctx()).is_err());
            let without = argv(&["-U", "--no-multiline", flag, "a", "pairs.txt"]);
            assert_eq!(super::super::exec::check_unsupported_flag_for_fallback("rg", &without), None);
        }

        let r_only = run_command(
            r#"rg -U -n -o 'Button[^>]*>\n    <Icon' app.tsx"#,
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_only.exit_code, 0, "stderr: {}", r_only.stderr);
        assert_eq!(r_only.stdout, "2:Button id=\"save\">\n3:    <Icon\n");

        // Stdin pipeline with -U.
        let r_stdin = run_command(
            r#"cat app.tsx | rg -n -U '<Button[^>]*>[\s\S]{0,120}<Icon\b'"#,
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_stdin.exit_code, 0, "stderr: {}", r_stdin.stderr);
        assert_eq!(
            r_stdin.stdout,
            "2:  <Button id=\"save\">\n3:    <Icon name=\"check\" />\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rg_max_columns_replaces_long_lines_and_matches_with_a_notice() {
        let dir = canonical_temp_dir("max_columns");
        // 74 bytes holding two matches.
        let long = format!("needle {} needle", "x".repeat(60));
        write_file(&dir, "long.txt", &format!("needle short\n{long}\nplain\n"));
        write_file(&dir, "crlf.txt", "needle short\r\nplain\r\n");
        let whole = format!("needle short\n{long}\n");
        // As recorded from ripgrep, which counts the matches only when it replaces them.
        let cut = "needle short\n[Omitted long matching line]\n";
        let notice = "[Omitted long matching line]\n";
        let three_notices = notice.repeat(3);
        // (arguments, stdout)
        let cases: &[(&[&str], &str)] = &[
            (&["-N", "-M50", "needle", "long.txt"], cut),
            (&["-N", "-M", "50", "needle", "long.txt"], cut),
            (&["-N", "--max-columns=50", "needle", "long.txt"], cut),
            (
                &["-M50", "needle", "long.txt"],
                "1:needle short\n2:[Omitted long matching line]\n",
            ),
            // The line ending is part of the length: 74 bytes and `\n` pass `-M75`, not `-M74`.
            (&["-N", "-M75", "needle", "long.txt"], whole.as_str()),
            (&["-N", "-M74", "needle", "long.txt"], cut),
            (&["-N", "-M13", "short", "long.txt"], "needle short\n"),
            (&["-N", "-M12", "short", "long.txt"], notice),
            (&["-N", "-M14", "short", "crlf.txt"], "needle short\n"),
            (&["-N", "-M13", "short", "crlf.txt"], notice),
            // `-M0` switches the limit off.
            (&["-N", "-M0", "needle", "long.txt"], whole.as_str()),
            // Under `-o` each printed match is measured, not its line.
            (
                &["-N", "-o", "-M6", "needle", "long.txt"],
                "needle\nneedle\nneedle\n",
            ),
            (
                &["-N", "-o", "-M5", "needle", "long.txt"],
                three_notices.as_str(),
            ),
            // An inverted match has no matches to count.
            (&["-N", "-v", "-M6", "needle", "long.txt"], "plain\n"),
            (&["-N", "-v", "-M5", "needle", "long.txt"], notice),
            // Context lines get their own notice.
            (
                &["-N", "-A1", "-M10", "short", "long.txt"],
                "[Omitted long matching line]\n[Omitted long context line]\n",
            ),
            (
                &["-A1", "-M13", "short", "long.txt"],
                "1:needle short\n2-[Omitted long context line]\n",
            ),
        ];
        for (args, expected) in cases {
            let (code, out, err) = search(true, args, &dir);
            assert_eq!(code, 0, "{args:?}: {err}");
            assert_eq!(out, *expected, "{args:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn line_regexp_requires_the_pattern_to_cover_the_whole_line() {
        let dir = canonical_temp_dir("line_regexp");
        let lines = ["foo", "foo bar", "foobar", "  foo", "foo"];
        write_file(&dir, "lf.txt", &format!("{}\n", lines.join("\n")));
        write_file(&dir, "crlf.txt", &format!("{}\r\n", lines.join("\r\n")));
        // (arguments, stdout for the `\n` file)
        let cases: &[(&[&str], &str)] = &[
            (&["-x", "foo"], "foo\nfoo\n"),
            (&["--line-regexp", "foo"], "foo\nfoo\n"),
            (&["-x", "fo*"], "foo\nfoo\n"),
            (&["-x", "-F", "foo"], "foo\nfoo\n"),
            (&["-x", "-i", "FOO"], "foo\nfoo\n"),
            (&["-x", "foo bar"], "foo bar\n"),
            (&["-xn", "foo"], "1:foo\n5:foo\n"),
            (&["-x", "-e", "foo", "-e", "foobar"], "foo\nfoobar\nfoo\n"),
            (&["-x", "-v", "foo"], "foo bar\nfoobar\n  foo\n"),
            (&["-x", "-c", "foo"], "2\n"),
            // Control: `-w` accepts the word anywhere on the line.
            (&["-w", "foo"], "foo\nfoo bar\n  foo\nfoo\n"),
        ];
        for (args, lf_out) in cases {
            for (file, eol) in [("lf.txt", "\n"), ("crlf.txt", "\r\n")] {
                // grep copies each line with its own ending; a `-c` count is not a line copy.
                let mut grep_args = args.to_vec();
                grep_args.push(file);
                let (code, out, err) = search(false, &grep_args, &dir);
                assert_eq!(code, 0, "grep {grep_args:?}: {err}");
                let expected = if args.contains(&"-c") {
                    lf_out.to_string()
                } else {
                    lf_out.replace('\n', eol)
                };
                assert_eq!(out, expected, "grep {grep_args:?}");

                // rg finds the same lines and always ends them with `\n`.
                let mut rg_args = vec!["-N"];
                rg_args.extend_from_slice(args);
                rg_args.push(file);
                let (code, out, err) = search(true, &rg_args, &dir);
                assert_eq!(code, 0, "rg {rg_args:?}: {err}");
                assert_eq!(out, *lf_out, "rg {rg_args:?}");
            }
        }
        // No line is exactly `oo`.
        assert_eq!(
            search(false, &["-x", "oo", "lf.txt"], &dir),
            (1, String::new(), String::new())
        );

        // Piped input takes the same route.
        let piped = search_stdin(false, &["-x", "foo"], &dir, b"foo\r\nfoo bar\r\n");
        assert_eq!(piped, (0, "foo\r\n".to_string(), String::new()));
        let piped = search_stdin(true, &["-xc", "foo"], &dir, b"foo\nfoo bar\nfoo\n");
        assert_eq!(piped, (0, "2\n".to_string(), String::new()));

        // `rg --counts` counts matching lines per pattern, with and without `-F`.
        for file in ["lf.txt", "crlf.txt"] {
            let regex = [
                "--counts", "-x", "-e", "foo", "-e", "foo bar", "-e", "oo", file,
            ];
            let (code, out, err) = search(true, &regex, &dir);
            assert_eq!(
                (code, out.as_str()),
                (0, "foo\t2\nfoo bar\t1\noo\t0\n"),
                "{file}: {err}"
            );
            let literal = ["--counts", "-x", "-F", "-e", "foo", "-e", "oo", file];
            let (code, out, err) = search(true, &literal, &dir);
            assert_eq!(
                (code, out.as_str()),
                (0, "foo\t2\noo\t0\n"),
                "{file}: {err}"
            );
            // Control without `-x`: both strings occur on all five lines.
            let substring = ["--counts", "-F", "-e", "foo", "-e", "oo", file];
            let (code, out, err) = search(true, &substring, &dir);
            assert_eq!(
                (code, out.as_str()),
                (0, "foo\t5\noo\t5\n"),
                "{file}: {err}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grep_include_exclude_and_exclude_dir_choose_files_by_name() {
        let dir = canonical_temp_dir("grep_include");
        let all = "a.go a_test.go b.rs sub/d.go sub/d_test.go vendor/e.go vendor/f.rs";
        for rel in all.split(' ') {
            write_file(&dir, rel, "hit\n");
        }
        let go = "a.go a_test.go sub/d.go sub/d_test.go vendor/e.go";
        let no_vendor = "a.go a_test.go b.rs sub/d.go sub/d_test.go";
        // (arguments placed in `grep -rl <arguments> hit .`, files found)
        let cases: &[(&[&str], &str)] = &[
            (&["--include=*.go"], go),
            (&["--include", "*.go"], go),
            (&["--include=*.go", "--include=*.rs"], all),
            (
                &["--exclude=*_test.go"],
                "a.go b.rs sub/d.go vendor/e.go vendor/f.rs",
            ),
            (
                &["--include=*.go", "--exclude=*_test.go"],
                "a.go sub/d.go vendor/e.go",
            ),
            // The last rule that matches a name decides; a name no rule matches is searched
            // unless the first rule is an `--include`.
            (&["--exclude=*_test.go", "--include=*.go"], all),
            (
                &["--exclude=*.go", "--include=a.go"],
                "a.go b.rs vendor/f.rs",
            ),
            (&["--exclude-dir=vendor"], no_vendor),
            (&["--exclude-dir", "vendor/"], no_vendor),
            (&["--exclude-dir=ven*"], no_vendor),
            (
                &["--exclude-dir=vendor", "--exclude-dir=sub"],
                "a.go a_test.go b.rs",
            ),
            // `--exclude-dir` names directories only.
            (&["--exclude-dir=*.go"], all),
            (
                &["--include=*.go", "--exclude-dir=vendor"],
                "a.go a_test.go sub/d.go sub/d_test.go",
            ),
            // Next to a `-g` whitelist the new flags only narrow it further. (`--exclude` used
            // to be folded into the `-g` list, which turned the pair into "everything".)
            (
                &["-g", "*.go", "--exclude=*_test.go"],
                "a.go sub/d.go vendor/e.go",
            ),
            (
                &["-g", "*.go", "--exclude-dir=vendor"],
                "a.go a_test.go sub/d.go sub/d_test.go",
            ),
            (
                &["-g", "!*_test.go", "--include=*.go"],
                "a.go sub/d.go vendor/e.go",
            ),
        ];
        // Twice: the first walk reads the disk, a repeat may be answered from the cached tree.
        for pass in ["first walk", "repeat walk"] {
            for (filters, expected) in cases {
                let mut args = vec!["-rl"];
                args.extend_from_slice(filters);
                args.extend_from_slice(&["hit", "."]);
                let (code, out, err) = search(false, &args, &dir);
                assert_eq!(code, 0, "{pass} {filters:?}: {err}");
                assert_eq!(
                    sorted_lines(&out).join(" "),
                    *expected,
                    "{pass} {filters:?}"
                );
            }
        }

        // The name rules also apply to files named on the command line.
        let skipped = search(false, &["--include=*.go", "hit", "b.rs"], &dir);
        assert_eq!(skipped, (1, String::new(), String::new()));
        let one_left = search(false, &["--exclude=*.rs", "hit", "b.rs", "a.go"], &dir);
        assert_eq!(one_left, (0, "a.go:hit\n".to_string(), String::new()));

        let (code, out, err) = search(false, &["-rl", "--include=[", "hit", "."], &dir);
        assert_eq!((code, out.as_str()), (2, ""));
        assert!(err.contains("grep: invalid --include glob '['"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// `a.foo`, `one/b c.foo` and `one/two/c.tar.foo`, each with one line.
    fn fd_exec_dir(tag: &str) -> PathBuf {
        let dir = canonical_temp_dir(tag);
        for file in ["a.foo", "one/b c.foo", "one/two/c.tar.foo"] {
            write_file(&dir, file, "line\n");
        }
        dir
    }

    #[tokio::test]
    async fn fd_unrestricted_includes_hidden_and_ignored_files_in_batches() {
        let dir = temp_dir("fd_unrestricted");
        write_file(&dir, ".ignore", "ignore.foo\n");
        for name in [".dot.foo", "ignore.foo", "plain.foo"] {
            write_file(&dir, name, "one\n");
        }
        let cwd = dir.to_string_lossy();
        for (flags, want) in [
            ("", "plain.foo\n"),
            ("-u", ".dot.foo ignore.foo plain.foo\n"),
            ("--unrestricted", ".dot.foo ignore.foo plain.foo\n"),
            ("-HI", ".dot.foo ignore.foo plain.foo\n"),
        ] {
            let cmd = format!("fd {flags} -e foo . -X echo {{/}}");
            let out = run_command(&cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(out.exit_code, 0, "{cmd}: {}", out.stderr);
            assert_eq!(out.stdout, want, "{cmd}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn fd_exec_fills_placeholders_and_passes_each_path_as_one_argument() {
        let dir = fd_exec_dir("fd_exec");
        let cwd = dir.to_string_lossy().into_owned();
        for (cmd, want) in [
            // Without a placeholder the path is added at the end, with its `./`.
            (
                "fd -e foo -x echo",
                "./a.foo\n./one/b c.foo\n./one/two/c.tar.foo\n",
            ),
            (
                "fd -e foo -x echo {}",
                "./a.foo\n./one/b c.foo\n./one/two/c.tar.foo\n",
            ),
            ("fd -e foo -x echo {.}", "a\none/b c\none/two/c.tar\n"),
            ("fd -e foo -x echo {/}", "a.foo\nb c.foo\nc.tar.foo\n"),
            ("fd -e foo -x echo {//}", ".\n./one\n./one/two\n"),
            ("fd -e foo -x echo {/.}", "a\nb c\nc.tar\n"),
            ("fd a.foo -x echo {/.}.bak:{}", "a.bak:./a.foo\n"),
            ("fd a.foo -x echo '{{}}' '{{{/}}}'", "{} {{/}} ./a.foo\n"),
            (
                "fd -e foo . one -x echo",
                "one/b c.foo\none/two/c.tar.foo\n",
            ),
            ("fd -e foo . ./one/two -x echo", "./one/two/c.tar.foo\n"),
            (
                "fd -e foo --strip-cwd-prefix -X echo",
                "a.foo one/b c.foo one/two/c.tar.foo\n",
            ),
            ("fd 'b c' -x printf '[%s]'", "[./one/b c.foo]"),
            // The words after `-x` belong to the command, up to `;`.
            ("fd -Hx echo -e {/} -t \\; a.foo", "a.foo -t\n"),
            ("fd --exec=echo a.foo", "./a.foo\n"),
            ("fd -e foo -1 -x echo {/}", "a.foo\n"),
            ("fd -j 4 -e foo --threads=1 -x echo {/.}", "a\nb c\nc.tar\n"),
            ("fd -j2 -e foo -x echo {/.}", "a\nb c\nc.tar\n"),
            // Several commands run in turn for each path.
            (
                "fd 'a|b' -t f -x echo 1 {/} \\; -x echo 2 {/}",
                "1 a.foo\n2 a.foo\n1 b c.foo\n2 b c.foo\n1 c.tar.foo\n2 c.tar.foo\n",
            ),
            ("fd nothing_here -x echo", ""),
        ] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(
                (r.exit_code, r.stdout.as_str()),
                (0, want),
                "{cmd}: {}",
                r.stderr
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fd_exec_batch_gives_all_paths_to_one_command() {
        let dir = fd_exec_dir("fd_batch");
        let cwd = dir.to_string_lossy().into_owned();
        for (cmd, want) in [
            (
                "fd -e foo -X echo",
                "./a.foo ./one/b c.foo ./one/two/c.tar.foo\n",
            ),
            ("fd -e foo -X echo {/} end", "a.foo b c.foo c.tar.foo end\n"),
            ("fd -e foo -X echo n={/.}", "n=a n=b c n=c.tar\n"),
            (
                "fd -e foo --batch-size 2 -X echo {/}",
                "a.foo b c.foo\nc.tar.foo\n",
            ),
            ("fd -e foo -X cat | wc -l", "3\n"),
            ("fd -e foo -X wc -l | tail -1 | tr -d ' '", "3total\n"),
            ("fd nothing_here -X echo ran", ""),
        ] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(
                (r.exit_code, r.stdout.as_str()),
                (0, want),
                "{cmd}: {}",
                r.stderr
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fd_batches_split_only_what_becomes_a_windows_command_line() {
        let paths: Vec<String> = (0..2000).map(|i| format!("./some/folder/{i}.rs")).collect();
        let batches = |words: &[&str]| {
            let given = FdCommandWords {
                batch: true,
                words: argv(words),
            };
            let exec = FdExec::new(vec![given]).unwrap().unwrap();
            fd_batches(&exec.commands[0], &paths, 0)
        };
        assert_eq!(batches(&["wc", "-l"]).len(), 1);
        let split = batches(&["some_program", "{}", "last"]);
        assert!(split.len() > 1);
        assert!(split
            .iter()
            .all(|a| a[0] == "some_program" && a[a.len() - 1] == "last"));
        assert!(split.iter().all(|a| a.join("   ").len() <= 16_384));
        let given: Vec<_> = split
            .iter()
            .flat_map(|a| a[1..a.len() - 1].to_vec())
            .collect();
        assert_eq!(given, paths);
    }

    #[tokio::test]
    async fn fd_exec_reports_failures_and_refuses_bad_requests_before_the_search() {
        let dir = fd_exec_dir("fd_exec_fail");
        let cwd = dir.to_string_lossy().into_owned();
        for (cmd, code, out, err) in [
            // Any failure makes the run exit 1. The commands left for that path are skipped,
            // the other paths are still handled.
            (
                "fd -e foo -x test {/} = a.foo \\; -x echo {/}",
                1,
                "a.foo\n",
                "",
            ),
            ("fd a.foo -X test other =", 1, "", ""),
            (
                "fd a.foo -x no_such_program_here",
                1,
                "",
                "no_such_program_here",
            ),
            ("fd a.foo -x", 2, "", "needs a command"),
            ("fd a.foo -X echo {} {}", 2, "", "only one placeholder"),
            ("fd a.foo -X {} x", 2, "", "fixed executable"),
            ("fd a.foo -x echo \\; -X echo", 2, "", "cannot be used with"),
            ("fd a.foo --batch-size 2", 2, "", "--exec-batch"),
            // A single argument is a pattern here, as in `fd`: never the contents of a folder.
            ("fd one/two -x echo", 2, "", "is a folder"),
        ] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(
                (r.exit_code, r.stdout.as_str()),
                (code, out),
                "{cmd}: {}",
                r.stderr
            );
            assert!(r.stderr.contains(err), "{cmd}: {}", r.stderr);
        }
        let r = run_command("fd one -x echo", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(
            (r.exit_code, r.stdout.as_str()),
            (0, "./one\n"),
            "{}",
            r.stderr
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fd_flags_are_told_apart_from_those_of_its_commands() {
        let unsupported = |args: &[&str]| check_fd_unsupported_flag(&argv(args));
        assert_eq!(
            unsupported(&["-e", "rs", "-x", "tool", "--weird", "-Z"]),
            None
        );
        assert_eq!(unsupported(&["-Htf", "-X", "wc", "-l"]), None);
        assert!(unsupported(&["--weird", "-x", "tool"]).is_some());
        assert!(unsupported(&["-x", "tool", ";", "--weird"]).is_some());
        assert_eq!(
            fd_commands(&argv(&["-Hx", "a", "-X", ";", "--exec=b"])),
            [argv(&["a", "-X"]), argv(&["b"])]
        );
        // `x` is the value of `-e` and of `-E`, and after `--` it is a pattern.
        for args in [&["-ex", "a"][..], &["-E", "-x", "a"], &["--", "-x", "a"]] {
            assert!(fd_commands(&argv(args)).is_empty(), "{args:?}");
        }
    }

    #[tokio::test]
    async fn fd_exec_wakes_blocked_programs_at_the_deadline() {
        let dir = fd_exec_dir("fd_exec_timeout");
        for prefix in ["", "true; "] {
            let cmd = format!(
                r#"{prefix}fd -j2 -e foo -x cmd.exe /c "ping.exe -n 8 127.0.0.1 >nul & rem {{}}""#
            );
            let r = run_command(&cmd, Some(&dir.to_string_lossy()), Some(400))
                .await
                .unwrap();
            assert_eq!(r.exit_code, 124, "{cmd}: {}", r.stderr);
            assert!(
                r.timed_out && !r.stderr.contains("watchdog"),
                "{cmd}: {}",
                r.stderr
            );
        }
        // A program killed at the deadline can still hold `dir` as its working directory.
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fd_exec_starts_programs_with_the_environment() {
        let dir = fd_exec_dir("fd_exec_env");
        let cwd = dir.to_string_lossy().into_owned();
        let r = run_command(
            "fd a.foo -x cmd.exe /c echo %SystemRoot% {/}",
            Some(&cwd),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert!(
            r.stdout.to_lowercase().contains("windows a.foo"),
            "{}",
            r.stdout
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fd_exec_stays_inside_the_root() {
        let dir = fd_exec_dir("fd_exec_root");
        let mut ctx = test_ctx();
        ctx.root = Some(dir.join("one"));
        let args = argv(&["b c", "-x", "cp", "{}", "../stolen.foo"]);
        let found = run_fd_raw_sync(&args, &dir.join("one"), &HashMap::new(), &ctx).unwrap();
        assert_eq!(found.code, 1);
        assert!(String::from_utf8_lossy(&found.stderr).contains("--root"));
        assert!(!dir.join("stolen.foo").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nothing_runs_when_fd_or_the_command_after_it_is_not_supported() {
        let dir = fd_exec_dir("fd_exec_preflight");
        let cwd = dir.to_string_lossy().into_owned();
        let env = crate::runner_win::cached_process_env();
        if crate::runner_win::resolve_executable(std::ffi::OsStr::new("fd"), &dir, &env).is_ok() {
            return; // Then Git Bash takes these over.
        }
        for cmd in [
            "echo x > made; fd --no-such-flag -x echo",
            "echo x > made; fd a.foo -x timeout 5 echo",
            "echo x > made; fd a.foo -x fd --no-such-flag",
        ] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_ne!(r.exit_code, 0, "{cmd}");
            assert!(!dir.join("made").exists(), "{cmd}");
        }
        let r = run_command("echo x > made; fd a.foo -x wc -l", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(r.exit_code, 0, "{}", r.stderr);
        assert!(dir.join("made").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fd_retries_a_rejected_regex_as_a_glob_and_pattern_errors_name_the_way_out() {
        let dir = canonical_temp_dir("auto_glob");
        for rel in ["a.rs", "b.txt", "bb", "sub/c.rs"] {
            write_file(&dir, rel, "foo(bar\n");
        }
        // Returns the run's result and the footer hint it left behind.
        let fd = |args: &[&str]| {
            let ctx = test_ctx();
            let result = run_fd_full_sync(&argv(args), &dir, &ctx);
            let hint = ctx.stats.meta.lock().hint.clone().unwrap_or_default();
            (result, hint)
        };
        let rs_files: Result<(i32, String, String), String> =
            Ok((0, "a.rs\nsub/c.rs\n".to_string(), String::new()));

        // `*.rs` is not a regex at all: it is searched as a glob and the footer says so.
        let (result, hint) = fd(&["*.rs"]);
        assert_eq!(result, rs_files);
        assert!(
            hint.contains("auto-glob: treated '*.rs' as glob (pass -g to silence)"),
            "{hint}"
        );
        // Asking for a glob gives the same list without the note.
        let (result, hint) = fd(&["-g", "*.rs"]);
        assert_eq!(result, rs_files);
        assert!(!hint.contains("auto-glob"), "{hint}");
        // A valid regex keeps its meaning even when it reads like a glob: `b*` is "zero or
        // more b", which every name satisfies. As a glob it would list `b.txt` and `bb` only.
        let (result, hint) = fd(&["b*"]);
        let every_entry = "a.rs\nb.txt\nbb\nsub\nsub/c.rs\n".to_string();
        assert_eq!(result, Ok((0, every_entry, String::new())));
        assert!(!hint.contains("auto-glob"), "{hint}");
        // `-F` asks for the literal text, so nothing is retried.
        let (result, hint) = fd(&["-F", "*.rs"]);
        assert_eq!(result, Ok((0, String::new(), String::new())));
        assert!(!hint.contains("auto-glob"), "{hint}");
        // Neither a regex nor a glob: the error names both ways out.
        let (result, _) = fd(&["foo(bar"]);
        let message = result.unwrap_err();
        assert!(
            message.starts_with("invalid pattern 'foo(bar'"),
            "{message}"
        );
        assert!(
            message.ends_with("(hint: pass -g for globs or -F for literal)"),
            "{message}"
        );

        // rg / grep: a rejected regex is reported with the two ways out, unless `-F` is on.
        let hint = "(hint: use -F for literal or escape regex metacharacters)";
        let (code, out, err) = search(true, &["foo(bar", "."], &dir);
        assert_eq!((code, out.as_str()), (2, ""));
        assert!(
            err.starts_with("rg: invalid pattern") && err.ends_with(hint),
            "{err}"
        );
        let (code, out, err) = search(true, &["-l", "-F", "foo(bar", "."], &dir);
        assert_eq!((code, err.as_str()), (0, ""));
        assert_eq!(sorted_lines(&out).join(" "), "a.rs b.txt bb sub/c.rs");

        let (code, out, err) = search(true, &["--counts", "-e", "foo(bar", "."], &dir);
        assert_eq!((code, out.as_str()), (2, ""));
        assert!(
            err.starts_with("rg: invalid pattern 'foo(bar'") && err.ends_with(hint),
            "{err}"
        );
        let (code, out, err) = search(true, &["--counts", "-F", "-e", "foo(bar", "."], &dir);
        assert_eq!((code, out.as_str(), err.as_str()), (0, "foo(bar\t4\n", ""));

        let (code, out, err) = search(false, &["-E", "foo(bar", "b.txt"], &dir);
        assert_eq!((code, out.as_str()), (2, ""));
        assert!(
            err.starts_with("grep: invalid pattern") && err.ends_with(hint),
            "{err}"
        );
        // In grep's default (basic) syntax a bare `(` is a literal, so there is no error.
        let basic = search(false, &["foo(bar", "b.txt"], &dir);
        assert_eq!(basic, (0, "foo(bar\n".to_string(), String::new()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grep_ends_each_printed_line_the_way_its_source_line_ended() {
        let dir = canonical_temp_dir("grep_eol");
        write_file(&dir, "crlf.txt", "alpha\r\nbeta\r\ngamma\r\n");
        write_file(&dir, "lf.txt", "alpha\nbeta\ngamma\n");
        // Both endings in one file, and a last line with no ending at all.
        write_file(&dir, "mixed.txt", "alpha\r\nbeta\ngamma");
        // (grep arguments, stdout)
        let cases: &[(&[&str], &str)] = &[
            (&["beta", "crlf.txt"], "beta\r\n"),
            (&["beta", "lf.txt"], "beta\n"),
            (&["a$", "crlf.txt"], "alpha\r\nbeta\r\ngamma\r\n"),
            (&["-v", "beta", "crlf.txt"], "alpha\r\ngamma\r\n"),
            (&["-n", "-A1", "alpha", "crlf.txt"], "1:alpha\r\n2-beta\r\n"),
            (&["-B1", "gamma", "crlf.txt"], "beta\r\ngamma\r\n"),
            (&["-H", "beta", "crlf.txt"], "crlf.txt:beta\r\n"),
            (&["-h", "beta", "crlf.txt", "lf.txt"], "beta\r\nbeta\n"),
            (&["a", "mixed.txt"], "alpha\r\nbeta\ngamma\n"),
            // Output that is not a copy of a source line keeps a plain `\n`.
            (&["-o", "beta", "crlf.txt"], "beta\n"),
            (&["-c", "a", "crlf.txt"], "3\n"),
            (&["-l", "beta", "crlf.txt"], "crlf.txt\n"),
        ];
        for (args, expected) in cases {
            let (code, out, err) = search(false, args, &dir);
            assert_eq!(code, 0, "grep {args:?}: {err}");
            assert_eq!(out, *expected, "grep {args:?}");
        }
        // The same through a directory walk, fresh and then possibly from cached file bytes.
        for pass in ["first walk", "repeat walk"] {
            let (code, out, err) = search(false, &["-r", "beta", "."], &dir);
            assert_eq!(code, 0, "{pass}: {err}");
            assert_eq!(
                out.replace("./", ""),
                "crlf.txt:beta\r\nlf.txt:beta\nmixed.txt:beta\n",
                "{pass}"
            );
        }
        // Piped input too.
        let piped = search_stdin(false, &["beta"], &dir, b"alpha\r\nbeta\r\n");
        assert_eq!(piped, (0, "beta\r\n".to_string(), String::new()));
        let piped = search_stdin(false, &["-v", "beta"], &dir, b"alpha\r\nbeta\ngamma");
        assert_eq!(piped, (0, "alpha\r\ngamma\n".to_string(), String::new()));

        // rg keeps normalizing every line ending to `\n`.
        let unified = search(true, &["-N", "a", "mixed.txt"], &dir);
        assert_eq!(
            unified,
            (0, "alpha\nbeta\ngamma\n".to_string(), String::new())
        );
        let unified = search(true, &["-N", "beta", "crlf.txt"], &dir);
        assert_eq!(unified, (0, "beta\n".to_string(), String::new()));
        let piped = search_stdin(true, &["beta"], &dir, b"alpha\r\nbeta\r\n");
        assert_eq!(piped, (0, "beta\n".to_string(), String::new()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn new_search_flags_reach_the_builtins_through_the_shell() {
        let dir = temp_dir("shell_flags");
        for rel in ["a.go", "a_test.go", "b.foo", "sub/c.go"] {
            write_file(&dir, rel, "hit\r\nlonger line with a hit in it\r\n");
        }
        let cwd = dir.to_string_lossy().into_owned();
        for (cmd, expected) in [
            ("rg -l --type-add='foo:*.foo' -tfoo hit", "b.foo"),
            (
                "grep -rl --include='*.go' --exclude='*_test.go' hit .",
                "a.go sub/c.go",
            ),
            ("grep -rlx --exclude-dir=sub hit .", "a.go a_test.go b.foo"),
            ("fd -t f '*.go'", "a.go a_test.go sub/c.go"),
        ] {
            let r = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(r.exit_code, 0, "{cmd}: {}", r.stderr);
            assert_eq!(sorted_lines(&r.stdout).join(" "), expected, "{cmd}");
        }
        let capped = run_command("rg -N -M10 hit a.go", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(
            capped.stdout, "hit\n[Omitted long matching line]\n",
            "{}",
            capped.stderr
        );
        let piped = run_command("cat a.go | grep -x hit", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(piped.stdout, "hit\r\n", "{}", piped.stderr);
        let globbed = run_command("fd '*.go'", Some(&cwd), None).await.unwrap();
        assert!(
            globbed.hint.as_deref().unwrap_or("").contains("auto-glob"),
            "{:?}",
            globbed.hint
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
