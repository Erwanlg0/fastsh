use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use crate::runner_win::OwnedHandle;

use super::ExecStats;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathAccess {
    Read,
    Write,
    Unlink,
}

/// Returns `true` when `raw` names the POSIX or Win32 null device (`/dev/null`, `NUL`, `\\.\NUL`).
/// Checked centrally so built-in readers never touch `symlink_metadata("NUL")` (`os error 1`)
/// and never join `"NUL"` onto `cwd` under `--root`.
pub(crate) fn is_null_device(raw: &str) -> bool {
    raw.eq_ignore_ascii_case("/dev/null")
        || raw.eq_ignore_ascii_case("nul")
        || raw.eq_ignore_ascii_case(r"\\.\nul")
        || raw.eq_ignore_ascii_case(r"\\?\nul")
}

fn local_entry_exists(cwd: &Path, raw: &str) -> bool {
    resolve_arg_path(cwd, raw).symlink_metadata().is_ok()
}

/// Resolves an `@N` overflow handle operand. `None` when `raw` is not a handle token;
/// handles only ever resolve for reads, so every write path shares this refusal.
pub(crate) fn resolve_spill_operand(
    raw: &str,
    access: PathAccess,
) -> Option<Result<PathBuf, String>> {
    use crate::ledger::{
        classify_spill_token, resolve_spill_handle, ParsedSpillToken, SpillLookup,
    };
    Some(match classify_spill_token(raw)? {
        ParsedSpillToken::Invalid(bad) => Err(format!(
            "[{bad} invalid spill handle — handles are positive integers starting at @1]"
        )),
        ParsedSpillToken::Valid(id) if access != PathAccess::Read => {
            Err(format!("[blocked: spill handle '@{id}' is read-only]"))
        }
        ParsedSpillToken::Valid(id) => match resolve_spill_handle(id) {
            SpillLookup::Found(p) => Ok(p),
            SpillLookup::Expired(id) => Err(format!("[@{id} expired — re-run the command]")),
            SpillLookup::Unknown(id) => Err(format!("[@{id} unknown spill handle]")),
        },
    })
}

#[derive(Clone)]
pub(crate) struct ExecCtx {
    pub stats: Arc<ExecStats>,
    pub root: Option<PathBuf>,
    pub abort_event: Option<Arc<OwnedHandle>>,
    pub allowed_read_files: Arc<Vec<PathBuf>>,
}

impl ExecCtx {
    pub fn resolve_path(
        &self,
        cwd: &Path,
        raw: &str,
        access: PathAccess,
    ) -> Result<PathBuf, String> {
        // An unset variable is no name for the folder the script is in. The empty path does not
        // exist, so a command that reads reports it like any other missing file.
        if raw.is_empty() {
            return match access {
                PathAccess::Read => Ok(PathBuf::new()),
                _ => Err("'': No such file or directory".to_string()),
            };
        }
        // The null device is neither inside nor outside `--root`: never join it onto `cwd`.
        if is_null_device(raw) {
            return Ok(PathBuf::from("NUL"));
        }
        if crate::ledger::classify_spill_token(raw).is_some() && !local_entry_exists(cwd, raw) {
            if let Some(spill) = resolve_spill_operand(raw, access) {
                return spill;
            }
        }
        let candidate = resolve_arg_path(cwd, raw);
        let resolved = match &self.root {
            Some(r) => match check_path_within_clean_root(r, &candidate, access) {
                Ok(p) => p,
                Err(_) => {
                    if access == PathAccess::Read {
                        if let Ok(canon) = canonicalize_clean(&candidate) {
                            if self
                                .allowed_read_files
                                .iter()
                                .any(|allowed| paths_equal_ci(allowed, &canon))
                                || crate::ledger::is_registered_spill_path(&canon)
                            {
                                return Ok(canon);
                            }
                        }
                    }
                    return Err(blocked_root_path_err(raw, r));
                }
            },
            None => candidate,
        };
        if access != PathAccess::Read {
            if let Some(bad) = raw_win32_trailing_dot_or_space_segment(raw) {
                return Err(format!(
                    "Windows trailing dot or space not allowed in '{raw}' (segment '{bad}')"
                ));
            }
        }
        Ok(resolved)
    }

    pub(crate) fn set_fallback_pref(&self, pref: crate::encoding::FallbackPreference) {
        self.stats.meta.lock().fallback_pref = Some(pref);
    }

    pub(crate) fn record_fallback_from_env(
        &self,
        env: &std::collections::HashMap<std::ffi::OsString, std::ffi::OsString>,
    ) {
        self.set_fallback_pref(crate::encoding::fallback_preference_from_env_map(Some(env)));
    }

    pub(crate) fn fallback_preference(&self) -> crate::encoding::FallbackPreference {
        if let Some(pref) = self.stats.meta.lock().fallback_pref {
            return pref;
        }
        crate::encoding::fallback_preference_from_env_map(None)
    }

    pub(crate) fn record_lossy_replacements(&self, count: usize) {
        if count > 0 {
            self.stats
                .lossy_replacements
                .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Normalizes `/f/...`, `F:/...`, and `F:\...` into a native Windows `PathBuf`.
/// Passes surrounding whitespace through verbatim: quoting decides the filename,
/// while directory entry points (`resolve_cwd`, CLI `--cwd`, `SessionManager`) trim explicitly.
pub fn normalize_windows_path(raw: &str) -> PathBuf {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() {
        if bytes.len() == 2 {
            let drive = (bytes[1] as char).to_ascii_uppercase();
            return PathBuf::from(format!("{drive}:\\"));
        }
        if bytes[2] == b'/' || bytes[2] == b'\\' {
            let drive = (bytes[1] as char).to_ascii_uppercase();
            let rest = &raw[3..];
            if memchr::memchr(b'/', rest.as_bytes()).is_some() {
                let norm = rest.replace('/', "\\");
                return PathBuf::from(format!("{drive}:\\{norm}"));
            }
            return PathBuf::from(format!("{drive}:\\{rest}"));
        }
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() >= 3
            && bytes[0].is_ascii_uppercase()
            && bytes[2] == b'\\'
            && memchr::memchr(b'/', bytes).is_none()
        {
            return PathBuf::from(raw);
        }
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let rest = &raw[2..];
        if rest.is_empty() {
            return PathBuf::from(format!("{drive}:\\"));
        }
        if memchr::memchr(b'/', rest.as_bytes()).is_some() {
            let normalized_rest = rest.replace('/', "\\");
            return PathBuf::from(format!("{drive}:{normalized_rest}"));
        }
        return PathBuf::from(format!("{drive}:{rest}"));
    }
    if memchr::memchr(b'/', bytes).is_some() {
        PathBuf::from(raw.replace('/', "\\"))
    } else {
        PathBuf::from(raw)
    }
}

/// Canonicalizes an existing path and strips the Windows `\\?\` verbatim prefix
/// only when the stripped path fits safely within legacy `MAX_PATH` (<= 240 UTF-16 units).
pub fn canonicalize_clean(path: &Path) -> io::Result<PathBuf> {
    let canon = fs::canonicalize(path)?;
    let s = canon.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
        let unc = format!(r"\\{stripped}");
        if unc.encode_utf16().count() > 240 {
            Ok(canon)
        } else {
            Ok(PathBuf::from(unc))
        }
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        if stripped.encode_utf16().count() > 240 {
            Ok(canon)
        } else {
            Ok(PathBuf::from(stripped))
        }
    } else {
        Ok(canon)
    }
}

/// Resolves and canonicalizes a `--root` fence directory.
pub fn resolve_root_dir(raw: &str) -> anyhow::Result<PathBuf> {
    if raw.trim().is_empty() {
        anyhow::bail!("root path cannot be empty");
    }
    let abs = resolve_cwd(Some(raw))?;
    let clean = canonicalize_clean(&abs)?;
    if !clean.is_dir() {
        anyhow::bail!("root path is not a directory: {}", clean.display());
    }
    Ok(clean)
}

pub(super) fn normalize_lexical_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

#[inline]
fn os_str_eq_ci(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    let ab = a.as_encoded_bytes();
    let bb = b.as_encoded_bytes();
    if ab.eq_ignore_ascii_case(bb) {
        return true;
    }
    if ab.is_ascii() && bb.is_ascii() {
        return false;
    }
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// Namespace-agnostic, case-insensitive component equality (`\\?\C:` == `C:`,
/// `\\?\UNC\srv\sh` == `\\srv\sh`, ASCII fast path with Unicode fallback).
#[inline]
pub(crate) fn path_components_eq_ci(a: Component<'_>, b: Component<'_>) -> bool {
    use std::path::Prefix;
    match (a, b) {
        (Component::Prefix(pa), Component::Prefix(pb)) => match (pa.kind(), pb.kind()) {
            (Prefix::Disk(da) | Prefix::VerbatimDisk(da), Prefix::Disk(db) | Prefix::VerbatimDisk(db)) => {
                da.eq_ignore_ascii_case(&db)
            }
            (
                Prefix::UNC(sa, sha) | Prefix::VerbatimUNC(sa, sha),
                Prefix::UNC(sb, shb) | Prefix::VerbatimUNC(sb, shb),
            ) => os_str_eq_ci(sa, sb) && os_str_eq_ci(sha, shb),
            (Prefix::Verbatim(va), Prefix::Verbatim(vb)) => os_str_eq_ci(va, vb),
            _ => os_str_eq_ci(pa.as_os_str(), pb.as_os_str()),
        },
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(na), Component::Normal(nb)) => os_str_eq_ci(na, nb),
        _ => false,
    }
}

pub(crate) fn path_starts_with_ci(candidate: &Path, root: &Path) -> bool {
    let mut c_it = candidate.components();
    for r_comp in root.components() {
        let Some(c_comp) = c_it.next() else {
            return false;
        };
        if !path_components_eq_ci(c_comp, r_comp) {
            return false;
        }
    }
    true
}

pub(crate) fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    let mut ac = a.components();
    let mut bc = b.components();
    loop {
        match (ac.next(), bc.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if !path_components_eq_ci(x, y) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Returns `Some(segment)` if any non-`.` / non-`..` segment of `raw` ends with
/// `.` or `' '` — non-verbatim Win32 APIs silently strip trailing dots and spaces,
/// so `'real.'` or `'real '` aliases `'real'` and `'sub./x'` aliases `'sub/x'`.
pub(crate) fn raw_win32_trailing_dot_or_space_segment(raw: &str) -> Option<&str> {
    let bytes = raw.as_bytes();
    let without_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &raw[2..]
    } else {
        raw
    };
    for seg in without_drive.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Some(seg);
        }
    }
    None
}

/// Returns `Some(".")` or `Some("..")` if `raw`'s final lexical path segment
/// (ignoring trailing separators and any leading Windows drive prefix like `C:`)
/// consists solely of `.` and `' '` — non-verbatim Win32 APIs strip trailing dots
/// and spaces, so `.`, `..`, `...`, `. `, ` .`, `.. `, `   `, and `sub/...` all
/// alias the current directory or its parent.
pub(crate) fn raw_trailing_dot_or_space_component(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim_end_matches(['/', '\\']);
    let bytes = trimmed.as_bytes();
    let without_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &trimmed[2..]
    } else {
        trimmed
    };
    let last = without_drive.rsplit(['/', '\\']).next().unwrap_or(without_drive);
    if last.is_empty() || !last.bytes().all(|b| matches!(b, b'.' | b' ')) {
        return None;
    }
    Some(if last.trim_end_matches(' ') == ".." {
        ".."
    } else {
        "."
    })
}

/// Returns `true` when raw user path syntax explicitly demands a directory target:
/// trailing `/` or `\` (even followed by trailing Win32 spaces like `'dir/ '`),
/// or a trailing Win32 dot/space-only component (`.`, `..`, `...`, `dir/.`, `dir/...`).
pub(crate) fn raw_implies_dir_target(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    let no_trail_sp = raw.trim_end_matches(' ');
    no_trail_sp.ends_with('/')
        || no_trail_sp.ends_with('\\')
        || raw_trailing_dot_or_space_component(raw).is_some()
}

/// Rejects NTFS Alternate Data Streams (`:` in normal components) and Windows
/// reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`,
/// `LPT1`..`LPT9`, `CONIN$`, `CONOUT$`) on file-creation / write paths.
pub(crate) fn validate_safe_write_path_components(path: &Path, allow_nul: bool) -> io::Result<()> {
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if s.contains(':') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "NTFS alternate data stream not allowed in '{}'",
                        path.display()
                    ),
                ));
            }
            if s.ends_with('.') || s.ends_with(' ') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Windows trailing dot or space not allowed in '{}'",
                        path.display()
                    ),
                ));
            }
            let stem = s.split('.').next().unwrap_or("").trim_end_matches(' ');
            if is_windows_reserved_device_name(stem, allow_nul) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Windows reserved device name not allowed in '{}'",
                        path.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn is_windows_reserved_device_name(stem: &str, allow_nul: bool) -> bool {
    if allow_nul && stem.eq_ignore_ascii_case("NUL") {
        return false;
    }
    // Win32 also maps the superscript digits `¹ ² ³` (U+00B9, U+00B2, U+00B3) onto
    // `COM1..3` / `LPT1..3`; `to_ascii_uppercase` leaves them untouched.
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

/// How [`resolve_safe_write_target`] treats a target that is, or must be, a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirTargetPolicy {
    /// Shell redirects: `> dir`, `> dir/`, `> file/` fail like bash (`Is a directory` /
    /// `Not a directory`).
    Error,
    /// `cp`/`mv` destinations: a directory (or `dir/` spelling) means "into that directory";
    /// the caller joins the source file name.
    IntoDir,
    /// Callers that accept an existing directory as-is (no directory diagnostics).
    // Part of the cross-track contract; no caller in this crate yet.
    #[allow(dead_code)]
    AllowExisting,
}

/// How [`resolve_safe_write_target`] treats the null device (`/dev/null`, `NUL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NullDevicePolicy {
    /// Writes are discarded (`> /dev/null`, `cp src /dev/null`).
    AllowSink,
    /// Operations that destroy their source (`mv src /dev/null`) are refused.
    RefuseDestructive,
}

/// Where a validated write operand points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolvedWriteTarget {
    /// `/dev/null`, `NUL`, `\\.\NUL`: discard the bytes.
    NullSink,
    /// `/dev/stdout` (or `/dev/fd/1`): the command's own stdout stream.
    Stdout,
    /// `/dev/stderr` (or `/dev/fd/2`): the command's own stderr stream.
    Stderr,
    /// A real file-system path, already root-checked and component-validated.
    File(PathBuf),
}

fn is_dev_stdout(raw: &str) -> bool {
    raw.eq_ignore_ascii_case("/dev/stdout") || raw == "/dev/fd/1"
}

fn is_dev_stderr(raw: &str) -> bool {
    raw.eq_ignore_ascii_case("/dev/stderr") || raw == "/dev/fd/2"
}

/// Returns `true` for the POSIX stream aliases `/dev/stdout`, `/dev/stderr`, `/dev/fd/1`,
/// `/dev/fd/2`: they name the command's own streams, never a file under `--root`.
pub(crate) fn is_std_stream_device(raw: &str) -> bool {
    is_dev_stdout(raw) || is_dev_stderr(raw)
}

/// Single validation point for every write operand (shell output redirects, `cp`/`mv`
/// destinations). In order:
/// 1. null device → [`ResolvedWriteTarget::NullSink`] or refusal per `null_policy`;
/// 2. `/dev/stdout` / `/dev/stderr` → the matching stream variant;
/// 3. Win32 trailing dot/space segments, NTFS alternate data streams and reserved device
///    names in the user-supplied path are refused (they write somewhere other than named);
/// 4. `--root` containment (`root` must already be canonical);
/// 5. directory semantics per `dir_policy`.
///
/// Error strings carry no command prefix; callers add `cp: ` / `redirect: ` etc.
pub(crate) fn resolve_safe_write_target(
    raw_path: &str,
    cwd: &Path,
    root: Option<&Path>,
    dir_policy: DirTargetPolicy,
    null_policy: NullDevicePolicy,
) -> Result<ResolvedWriteTarget, String> {
    if raw_path.is_empty() {
        return Err("'': No such file or directory".to_string());
    }
    if is_null_device(raw_path) {
        return match null_policy {
            NullDevicePolicy::AllowSink => Ok(ResolvedWriteTarget::NullSink),
            NullDevicePolicy::RefuseDestructive => Err(format!(
                "refusing to use the null device '{raw_path}' as a destination (the source would be lost)"
            )),
        };
    }
    if is_dev_stdout(raw_path) {
        return Ok(ResolvedWriteTarget::Stdout);
    }
    if is_dev_stderr(raw_path) {
        return Ok(ResolvedWriteTarget::Stderr);
    }
    if crate::ledger::classify_spill_token(raw_path).is_some()
        && !local_entry_exists(cwd, raw_path)
    {
        if let Some(Err(e)) = resolve_spill_operand(raw_path, PathAccess::Write) {
            return Err(e);
        }
    }
    let implies_dir = raw_implies_dir_target(raw_path);
    // `cp f .` / `cp f dir/..` legitimately name directories; only non-directory spellings
    // can alias another file through Win32 trailing dot/space stripping.
    if !(implies_dir && dir_policy != DirTargetPolicy::Error) {
        if let Some(bad) = raw_win32_trailing_dot_or_space_segment(raw_path) {
            return Err(format!(
                "refusing to write unsafe Win32 path segment '{bad}' in '{raw_path}'"
            ));
        }
    }
    // Validate only the user-supplied spelling: `cwd` components are not the caller's to fix.
    validate_safe_write_path_components(&normalize_windows_path(raw_path), false)
        .map_err(|e| format!("{raw_path}: {e}"))?;
    let candidate = resolve_arg_path(cwd, raw_path);
    let resolved = match root {
        Some(r) => check_path_within_clean_root(r, &candidate, PathAccess::Write)
            .map_err(|_| blocked_root_path_err(raw_path, r))?,
        None => candidate,
    };
    if dir_policy == DirTargetPolicy::Error {
        let meta = fs::metadata(&resolved).ok();
        let is_dir = meta.as_ref().is_some_and(fs::Metadata::is_dir);
        if is_dir {
            return Err(format!("{raw_path}: Is a directory"));
        }
        if implies_dir {
            // bash: `> file/` on an existing non-directory is ENOTDIR; a missing `dir/`
            // can never be created by a file redirect (EISDIR). Win32 refuses to stat
            // `file\`, so probe the spelling without trailing separators.
            let exists = meta.is_some()
                || fs::symlink_metadata(resolved.components().collect::<PathBuf>()).is_ok();
            return Err(if exists {
                format!("{raw_path}: Not a directory")
            } else {
                format!("{raw_path}: Is a directory")
            });
        }
    }
    Ok(ResolvedWriteTarget::File(resolved))
}

pub(super) fn blocked_root_err() -> String {
    "[blocked by --root: path escapes allowed root]".to_string()
}

pub(super) fn blocked_root_path_err(operand: &str, root: &Path) -> String {
    format!(
        "[blocked by --root: '{operand}' escapes allowed root '{}']",
        root.display()
    )
}

/// Fail-closed root containment check when `clean_root` is already canonicalized.
/// Uses a single-syscall `canonicalize_clean` fast path whenever the path contains
/// no `..` components, falling back to eager step-by-step canonicalization when `..`
/// is present so `escape_junction/..` still fails closed.
pub(crate) fn check_path_within_clean_root(
    clean_root: &Path,
    candidate: &Path,
    access: PathAccess,
) -> Result<PathBuf, String> {
    // Reject drive-relative paths like `D:foo` unless already joined cleanly
    let mut comps = candidate.components();
    if let Some(Component::Prefix(_)) = comps.next() {
        if !candidate.has_root() {
            return Err(blocked_root_err());
        }
    }

    let raw_abs = std::path::absolute(candidate).map_err(|_| blocked_root_err())?;

    // If `..` appears anywhere in the path, walk step-by-step so an intermediate
    // junction/symlink escaping root cannot be lexically folded away by `..`.
    if raw_abs.components().any(|c| matches!(c, Component::ParentDir)) {
        return check_path_within_clean_root_stepwise(clean_root, &raw_abs, access);
    }

    let abs = normalize_lexical_components(&raw_abs);

    // 1. Unlink on a symlink/reparse point: validate only its parent directory.
    if access == PathAccess::Unlink {
        if let Ok(meta) = fs::symlink_metadata(&abs) {
            if is_reparse_or_symlink(&meta) {
                let parent = abs.parent().ok_or_else(blocked_root_err)?;
                let file_name = abs.file_name().ok_or_else(blocked_root_err)?;
                let clean_parent = canonicalize_clean(parent).map_err(|_| blocked_root_err())?;
                if !path_starts_with_ci(&clean_parent, clean_root) {
                    return Err(blocked_root_err());
                }
                return Ok(clean_parent.join(file_name));
            }
        }
    }

    // 2. Single-syscall canonicalization for existing targets.
    match canonicalize_clean(&abs) {
        Ok(canon) => {
            if path_starts_with_ci(&canon, clean_root) {
                return Ok(canon);
            }
            return Err(blocked_root_err());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(blocked_root_err()),
    }

    // Reject dangling symlinks/junctions on Read/Write (fail closed).
    if let Ok(meta) = fs::symlink_metadata(&abs) {
        if is_reparse_or_symlink(&meta) {
            return Err(blocked_root_err());
        }
    }

    // 3. Target does not exist: walk up to the first existing ancestor, canonicalize it
    // once, re-attach the missing suffix, and verify containment.
    let mut missing_suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = abs.as_path();
    let clean_ancestor = loop {
        let Some(name) = cur.file_name() else {
            return Err(blocked_root_err());
        };
        missing_suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return Err(blocked_root_err());
        };
        cur = parent;
        match canonicalize_clean(cur) {
            Ok(canon) => break canon,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Ok(meta) = fs::symlink_metadata(cur) {
                    if is_reparse_or_symlink(&meta) {
                        return Err(blocked_root_err());
                    }
                }
            }
            Err(_) => return Err(blocked_root_err()),
        }
    };

    let mut rebuilt = clean_ancestor;
    for seg in missing_suffix.into_iter().rev() {
        rebuilt.push(seg);
    }
    let final_clean = normalize_lexical_components(&rebuilt);
    if path_starts_with_ci(&final_clean, clean_root) {
        Ok(final_clean)
    } else {
        Err(blocked_root_err())
    }
}

fn check_path_within_clean_root_stepwise(
    clean_root: &Path,
    abs: &Path,
    access: PathAccess,
) -> Result<PathBuf, String> {
    let raw_comps: Vec<Component<'_>> = abs.components().collect();
    let mut cur = PathBuf::new();

    for (idx, comp) in raw_comps.iter().enumerate() {
        let is_last = idx + 1 == raw_comps.len();
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.pop() {
                    return Err(blocked_root_err());
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        let is_sym = is_reparse_or_symlink(&meta);
                        if is_last && access == PathAccess::Unlink && is_sym {
                            let parent = cur.parent().ok_or_else(blocked_root_err)?;
                            let clean_parent =
                                canonicalize_clean(parent).map_err(|_| blocked_root_err())?;
                            if !path_starts_with_ci(&clean_parent, clean_root) {
                                return Err(blocked_root_err());
                            }
                            return Ok(clean_parent.join(seg));
                        }
                        cur = canonicalize_clean(&cur).map_err(|_| blocked_root_err())?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => return Err(blocked_root_err()),
                }
            }
        }
    }

    let final_clean = normalize_lexical_components(&cur);
    if path_starts_with_ci(&final_clean, clean_root) {
        Ok(final_clean)
    } else {
        Err(blocked_root_err())
    }
}

/// Fail-closed root containment check for Read, Write, and Unlink operations.
pub(crate) fn check_path_within_root_access(
    root: &Path,
    candidate: &Path,
    access: PathAccess,
) -> Result<PathBuf, String> {
    let clean_root = canonicalize_clean(root).map_err(|_| blocked_root_err())?;
    check_path_within_clean_root(&clean_root, candidate, access)
}

pub(crate) fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Ensures `candidate` (existing or not yet created) stays inside canonical `root`.
pub fn check_path_within_root(root: &Path, candidate: &Path) -> Result<PathBuf, String> {
    check_path_within_root_access(root, candidate, PathAccess::Write)
}

/// Resolves an optional `cwd` string without `\\?\` verbatim prefixes.
pub fn resolve_cwd(cwd: Option<&str>) -> anyhow::Result<PathBuf> {
    let base = std::env::current_dir()?;
    let target = match cwd {
        Some(raw) if !raw.trim().is_empty() => {
            let p = normalize_windows_path(raw.trim());
            if p.is_absolute() {
                p
            } else {
                base.join(p)
            }
        }
        _ => base,
    };
    let abs = std::path::absolute(&target)?;
    Ok(canonicalize_clean(&abs).unwrap_or_else(|_| normalize_lexical_components(&abs)))
}

pub(crate) fn resolve_arg_path(cwd: &Path, raw: &str) -> PathBuf {
    if is_null_device(raw) {
        return PathBuf::from("NUL");
    }
    let p = normalize_windows_path(raw);
    if p.is_absolute() {
        return p;
    }
    let mut comps = p.components();
    if let Some(Component::Prefix(pref)) = comps.next() {
        // Drive-relative path like `C:file` or `C:sub\file` (Disk prefix without RootDir):
        // resolve against the shell's logical `cwd` when on the same drive so we never open
        // files relative to the MCP server's OS process working directory.
        if let std::path::Prefix::Disk(d) = pref.kind() {
            let cwd_same_drive = match cwd.components().next() {
                Some(Component::Prefix(cp)) => match cp.kind() {
                    std::path::Prefix::Disk(cd) | std::path::Prefix::VerbatimDisk(cd) => {
                        cd.eq_ignore_ascii_case(&d)
                    }
                    _ => false,
                },
                _ => false,
            };
            if cwd_same_drive {
                let rest: PathBuf = comps.collect();
                return if rest.as_os_str().is_empty() {
                    cwd.to_path_buf()
                } else {
                    cwd.join(rest)
                };
            }
        }
        return p;
    }
    cwd.join(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fence_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fastsh_fence_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("file.txt"), "x").unwrap();
        canonicalize_clean(&dir).unwrap()
    }

    #[test]
    fn write_target_resolver_maps_devices_and_directory_policies() {
        use DirTargetPolicy::{AllowExisting, Error, IntoDir};
        use NullDevicePolicy::{AllowSink, RefuseDestructive};
        let dir = fence_dir("resolver");
        let r = |raw: &str, d, n| resolve_safe_write_target(raw, &dir, Some(&dir), d, n);

        assert_eq!(
            r("/dev/null", Error, AllowSink),
            Ok(ResolvedWriteTarget::NullSink)
        );
        assert_eq!(
            r("NUL", IntoDir, AllowSink),
            Ok(ResolvedWriteTarget::NullSink)
        );
        assert!(r("/dev/null", IntoDir, RefuseDestructive)
            .unwrap_err()
            .contains("null device"));
        assert_eq!(
            r("/dev/stdout", Error, AllowSink),
            Ok(ResolvedWriteTarget::Stdout)
        );
        assert_eq!(
            r("/dev/fd/2", Error, AllowSink),
            Ok(ResolvedWriteTarget::Stderr)
        );

        assert_eq!(
            r("sub", Error, AllowSink),
            Err("sub: Is a directory".to_string())
        );
        assert_eq!(
            r("sub/", Error, AllowSink),
            Err("sub/: Is a directory".to_string())
        );
        assert_eq!(
            r("file.txt/", Error, AllowSink),
            Err("file.txt/: Not a directory".to_string())
        );
        assert_eq!(
            r("missing/", Error, AllowSink),
            Err("missing/: Is a directory".to_string())
        );
        assert_eq!(
            r("sub", IntoDir, AllowSink),
            Ok(ResolvedWriteTarget::File(dir.join("sub")))
        );
        assert_eq!(
            r("sub/", AllowExisting, AllowSink),
            Ok(ResolvedWriteTarget::File(dir.join("sub")))
        );
        assert_eq!(
            r("new.txt", Error, AllowSink),
            Ok(ResolvedWriteTarget::File(dir.join("new.txt")))
        );

        assert_eq!(
            r("", Error, AllowSink),
            Err("'': No such file or directory".to_string())
        );
        assert!(r("../escape.txt", Error, AllowSink)
            .unwrap_err()
            .starts_with("[blocked by --root"));
        for bad in [
            "out.txt.",
            "out.txt ",
            "out.txt:ads",
            "CON",
            "com1.txt",
            "COM\u{00B9}",
            "lpt\u{00B3}.log",
        ] {
            assert!(r(bad, Error, AllowSink).is_err(), "{bad:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn null_device_operands_never_join_cwd() {
        let cwd = Path::new(r"C:\work\proj");
        for raw in ["/dev/null", "NUL", "nul", r"\\.\NUL", r"\\?\nul"] {
            assert!(is_null_device(raw), "{raw}");
            assert_eq!(resolve_arg_path(cwd, raw), PathBuf::from("NUL"), "{raw}");
        }
        assert!(!is_null_device("null"));
        assert!(!is_null_device("nul.txt"));
        assert!(!is_null_device("/dev/nullx"));
        assert_eq!(resolve_arg_path(cwd, "nul.txt"), cwd.join("nul.txt"));
        assert_eq!(resolve_arg_path(cwd, "sub/x"), cwd.join(r"sub\x"));
    }

    #[test]
    fn resolve_path_null_device_bypasses_root_join() {
        let root = std::env::temp_dir();
        let ctx = ExecCtx {
            stats: Arc::new(ExecStats::default()),
            root: Some(root.clone()),
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        for access in [PathAccess::Read, PathAccess::Write] {
            assert_eq!(
                ctx.resolve_path(&root, "/dev/null", access).unwrap(),
                PathBuf::from("NUL")
            );
            assert_eq!(ctx.resolve_path(&root, "NUL", access).unwrap(), PathBuf::from("NUL"));
        }
    }

    #[test]
    fn resolve_path_prefers_existing_local_file_over_spill_handle() {
        let dir = std::env::temp_dir().join(format!(
            "fastsh_fence_at1_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spill_file = std::env::temp_dir().join(format!(
            "fastsh_fence_spill_{}.txt",
            std::process::id()
        ));
        std::fs::write(&spill_file, b"spill content").unwrap();
        let spill_id = crate::ledger::register_spill(spill_file.clone())
            .expect("spill handle registration succeeds");
        let token = format!("@{spill_id}");

        let ctx = ExecCtx {
            stats: Arc::new(ExecStats::default()),
            root: Some(dir.clone()),
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };

        // Without a local `@N` file, an unregistered handle fails as unknown, and a live handle
        // resolves to the spill file for reads while remaining read-only for unlinks/writes.
        assert!(ctx
            .resolve_path(&dir, "@999999999", PathAccess::Read)
            .unwrap_err()
            .contains("unknown spill handle"));
        let resolved_spill = ctx.resolve_path(&dir, &token, PathAccess::Read).unwrap();
        assert_eq!(
            canonicalize_clean(&resolved_spill).unwrap(),
            canonicalize_clean(&spill_file).unwrap()
        );
        assert!(ctx
            .resolve_path(&dir, &token, PathAccess::Unlink)
            .unwrap_err()
            .contains("read-only"));

        // Once a literal local file named `@N` exists, local resolution beats even a live spill
        // handle (still constrained by `--root`).
        let local = dir.join(&token);
        std::fs::write(&local, b"local content").unwrap();
        let read_path = ctx.resolve_path(&dir, &token, PathAccess::Read).unwrap();
        assert_eq!(
            canonicalize_clean(&read_path).unwrap(),
            canonicalize_clean(&local).unwrap()
        );
        let unlink_path = ctx.resolve_path(&dir, &token, PathAccess::Unlink).unwrap();
        assert_eq!(
            canonicalize_clean(&unlink_path).unwrap(),
            canonicalize_clean(&local).unwrap()
        );

        let _ = std::fs::remove_file(&spill_file);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
