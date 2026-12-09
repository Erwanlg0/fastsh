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
        let candidate = resolve_arg_path(cwd, raw);
        match &self.root {
            Some(r) => match check_path_within_clean_root(r, &candidate, access) {
                Ok(p) => Ok(p),
                Err(_) => {
                    if access == PathAccess::Read && !self.allowed_read_files.is_empty() {
                        if let Ok(canon) = canonicalize_clean(&candidate) {
                            if self.allowed_read_files.iter().any(|allowed| {
                                path_starts_with_ci(allowed, &canon)
                                    && path_starts_with_ci(&canon, allowed)
                            }) {
                                return Ok(canon);
                            }
                        }
                    }
                    Err(blocked_root_path_err(raw, r))
                }
            },
            None => Ok(candidate),
        }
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
pub fn normalize_windows_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() {
        if bytes.len() == 2 {
            let drive = (bytes[1] as char).to_ascii_uppercase();
            return PathBuf::from(format!("{drive}:\\"));
        }
        if bytes[2] == b'/' || bytes[2] == b'\\' {
            let drive = (bytes[1] as char).to_ascii_uppercase();
            let rest = &trimmed[3..];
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
            return PathBuf::from(trimmed);
        }
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let rest = &trimmed[2..];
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
        PathBuf::from(trimmed.replace('/', "\\"))
    } else {
        PathBuf::from(trimmed)
    }
}

/// Canonicalizes an existing path and strips the Windows `\\?\` verbatim prefix
/// when the resulting path fits safely within legacy `MAX_PATH` (<= 240 UTF-16 units).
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

pub(super) fn path_starts_with_ci(candidate: &Path, root: &Path) -> bool {
    let mut c_it = candidate.components();
    for r_comp in root.components() {
        let Some(c_comp) = c_it.next() else {
            return false;
        };
        if !c_comp
            .as_os_str()
            .as_encoded_bytes()
            .eq_ignore_ascii_case(r_comp.as_os_str().as_encoded_bytes())
        {
            return false;
        }
    }
    true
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

    // 2. Single-syscall canonicalization for existing targets (GetFinalPathNameByHandleW
    // resolves all intermediate junctions and symlinks in one OS call).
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
    // once, re-attach the normalized missing suffix, and check containment.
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
            let p = normalize_windows_path(raw);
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
    let p = normalize_windows_path(raw);
    if p.is_absolute() || matches!(p.components().next(), Some(Component::Prefix(_))) {
        p
    } else {
        cwd.join(p)
    }
}
