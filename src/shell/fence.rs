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
            Some(r) => match check_path_within_root_access(r, &candidate, access) {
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
        if let Ok(mut g) = self.stats.fallback_pref.lock() {
            *g = Some(pref);
        }
    }

    pub(crate) fn record_fallback_from_env(
        &self,
        env: &std::collections::HashMap<std::ffi::OsString, std::ffi::OsString>,
    ) {
        self.set_fallback_pref(crate::encoding::fallback_preference_from_env_map(Some(env)));
    }

    pub(crate) fn fallback_preference(&self) -> crate::encoding::FallbackPreference {
        if let Ok(g) = self.stats.fallback_pref.lock() {
            if let Some(pref) = *g {
                return pref;
            }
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
            let rest = trimmed[3..].replace('/', "\\");
            return PathBuf::from(format!("{drive}:\\{rest}"));
        }
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let rest = &trimmed[2..];
        let normalized_rest = rest.replace('/', "\\");
        if normalized_rest.is_empty() {
            return PathBuf::from(format!("{drive}:\\"));
        }
        return PathBuf::from(format!("{drive}:{normalized_rest}"));
    }
    PathBuf::from(trimmed.replace('/', "\\"))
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
    let c_comps: Vec<String> = candidate
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let r_comps: Vec<String> = root
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    c_comps.len() >= r_comps.len() && c_comps[..r_comps.len()] == r_comps[..]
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

/// Fail-closed root containment check for Read, Write, and Unlink operations.
pub(crate) fn check_path_within_root_access(
    root: &Path,
    candidate: &Path,
    access: PathAccess,
) -> Result<PathBuf, String> {
    let clean_root = canonicalize_clean(root).map_err(|_| blocked_root_err())?;

    // Reject drive-relative paths like `D:foo` unless already joined cleanly
    let mut comps = candidate.components();
    if let Some(Component::Prefix(pref)) = comps.next() {
        if !candidate.has_root() {
            let _ = pref;
            return Err(blocked_root_err());
        }
    }

    let abs = std::path::absolute(candidate).map_err(|_| blocked_root_err())?;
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
                            // Removing/moving a symlink inside root: verify its parent resolves inside root.
                            let parent = cur.parent().ok_or_else(blocked_root_err)?;
                            let clean_parent =
                                canonicalize_clean(parent).map_err(|_| blocked_root_err())?;
                            if !path_starts_with_ci(&clean_parent, &clean_root) {
                                return Err(blocked_root_err());
                            }
                            return Ok(clean_parent.join(seg));
                        }
                        if is_sym || meta.is_dir() || is_last {
                            // Canonicalize existing directory / reparse point right away so a later `..`
                            // cannot lexically undo a junction that crossed out of root.
                            cur = canonicalize_clean(&cur).map_err(|_| blocked_root_err())?;
                        } else {
                            // Non-dir file in intermediate position: fail closed.
                            cur = canonicalize_clean(&cur).map_err(|_| blocked_root_err())?;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => return Err(blocked_root_err()),
                }
            }
        }
    }

    let final_clean = normalize_lexical_components(&cur);
    if path_starts_with_ci(&final_clean, &clean_root) {
        Ok(final_clean)
    } else {
        Err(blocked_root_err())
    }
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
