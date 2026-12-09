use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_BUF_CAP: usize = 64 * 1024;
const MAX_TMP_CREATE_ATTEMPTS: usize = 8;
const RENAME_BACKOFF_MS: [u64; 5] = [10, 25, 50, 100, 150];

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Streaming atomic file writer that writes to a fenced sibling temp file and
/// commits via bounded Windows-lock retry `fs::rename`, cleaning up on error/`Drop`.
pub(crate) struct SafeAtomicFile {
    dst_path: PathBuf,
    tmp_path: PathBuf,
    writer: Option<BufWriter<File>>,
    invalidate_cache: bool,
    committed: bool,
}

impl SafeAtomicFile {
    /// Creates a new `SafeAtomicFile` with default 64 KiB `BufWriter` capacity.
    pub(crate) fn create(
        dst: &Path,
        root: Option<&Path>,
        invalidate_cache: bool,
    ) -> io::Result<Self> {
        Self::with_capacity(dst, root, invalidate_cache, DEFAULT_BUF_CAP)
    }

    /// Creates a new `SafeAtomicFile` with explicit `BufWriter` capacity.
    pub(crate) fn with_capacity(
        dst: &Path,
        root: Option<&Path>,
        invalidate_cache: bool,
        buf_cap: usize,
    ) -> io::Result<Self> {
        if dst.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target path is empty",
            ));
        }
        if is_raw_dir_path(dst) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("target '{}' is a directory", dst.display()),
            ));
        }
        validate_safe_path_components(dst)?;

        let resolved_dst = match root {
            Some(r) => {
                let clean_root = crate::shell::canonicalize_clean(r).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "[blocked by --root: path escapes allowed root]",
                    )
                })?;
                let checked = crate::shell::fence::check_path_within_clean_root(
                    &clean_root,
                    dst,
                    crate::shell::PathAccess::Write,
                )
                .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
                if paths_equal_ci(&checked, &clean_root) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "[blocked by --root: target cannot be root directory]",
                    ));
                }
                checked
            }
            None => dst.to_path_buf(),
        };

        if resolved_dst.file_name().is_none()
            || resolved_dst.is_dir()
            || fs::symlink_metadata(&resolved_dst).is_ok_and(|m| m.is_dir())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("target '{}' is a directory", dst.display()),
            ));
        }

        if let Some(parent) = resolved_dst.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }

        let base = resolved_dst
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("out");
        let pid = std::process::id();
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();

        let mut last_err: Option<io::Error> = None;
        let base_prefix = if base.len() > 120 {
            let mut end = 120;
            while end > 0 && !base.is_char_boundary(end) {
                end -= 1;
            }
            &base[..end]
        } else {
            base
        };
        for _ in 0..MAX_TMP_CREATE_ATTEMPTS {
            let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!("{base_prefix}.tmp.{pid}-{ms}-{seq}");
            debug_assert!(
                !tmp_name.contains(['/', '\\']) && tmp_name != "..",
                "atomic temp file name must stay a single segment"
            );
            let tmp_path = resolved_dst.with_file_name(tmp_name);

            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
            {
                Ok(file) => {
                    return Ok(Self {
                        dst_path: resolved_dst,
                        tmp_path,
                        writer: Some(BufWriter::with_capacity(buf_cap, file)),
                        invalidate_cache,
                        committed: false,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    last_err = Some(e);
                }
                Err(e) => return Err(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "failed to create unique atomic temporary file",
            )
        }))
    }

    /// Returns a mutable reference to the underlying buffered writer.
    pub(crate) fn writer_mut(&mut self) -> io::Result<&mut BufWriter<File>> {
        self.writer
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "atomic file writer closed"))
    }

    /// Flushes buffered data, closes the file handle, atomically renames temp -> dst
    /// with transient Windows sharing/AV lock backoff, and optionally invalidates
    /// `workspace_cache::global()`. Returns the resolved destination path.
    pub(crate) fn commit(self) -> io::Result<PathBuf> {
        self.commit_inner(false)
    }

    /// Durable variant of `commit`: calls `File::sync_all()` (`FlushFileBuffers` on
    /// Windows) after flushing the `BufWriter` and before closing/renaming.
    pub(crate) fn commit_durable(self) -> io::Result<PathBuf> {
        self.commit_inner(true)
    }

    fn commit_inner(mut self, durable: bool) -> io::Result<PathBuf> {
        if let Some(mut writer) = self.writer.take() {
            writer.flush()?;
            if durable {
                let file = writer.into_inner().map_err(|e| e.into_error())?;
                file.sync_all()?;
            } else {
                drop(writer);
            }
        }
        rename_with_backoff(&self.tmp_path, &self.dst_path)?;
        self.committed = true;
        if self.invalidate_cache {
            crate::workspace_cache::global().invalidate_file_mutation(&self.dst_path, true);
        }
        Ok(self.dst_path.clone())
    }
}

impl Write for SafeAtomicFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer_mut()?.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer_mut()?.flush()
    }
}

impl Drop for SafeAtomicFile {
    /// If `!self.committed`, drops `self.writer.take()` FIRST (releasing Win32 handle)
    /// and best-effort removes `self.tmp_path`.
    fn drop(&mut self) {
        if !self.committed {
            drop(self.writer.take());
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

/// Full-buffer atomic write helper built on `SafeAtomicFile::create` + `write_all` + `commit`.
pub(crate) fn write_atomic_safe(
    dst: &Path,
    bytes: &[u8],
    root: Option<&Path>,
    invalidate_cache: bool,
) -> io::Result<PathBuf> {
    let mut file = SafeAtomicFile::create(dst, root, invalidate_cache)?;
    file.write_all(bytes)?;
    file.commit()
}

/// Durable full-buffer atomic write helper built on `SafeAtomicFile::create` + `write_all` + `commit_durable`.
pub(crate) fn write_atomic_durable(
    dst: &Path,
    bytes: &[u8],
    root: Option<&Path>,
    invalidate_cache: bool,
) -> io::Result<PathBuf> {
    let mut file = SafeAtomicFile::create(dst, root, invalidate_cache)?;
    file.write_all(bytes)?;
    file.commit_durable()
}

fn validate_safe_path_components(path: &Path) -> io::Result<()> {
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if s.contains(':') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("NTFS alternate data stream not allowed in '{}'", path.display()),
                ));
            }
            let stem = s.split('.').next().unwrap_or("").trim_end_matches(' ');
            if is_windows_reserved_device_name(stem) {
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

fn is_windows_reserved_device_name(stem: &str) -> bool {
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub(crate) fn is_raw_dir_target(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed == "."
        || trimmed == ".."
        || trimmed.ends_with('/')
        || trimmed.ends_with('\\')
        || trimmed.ends_with("/.")
        || trimmed.ends_with("\\.")
        || trimmed.ends_with("/..")
        || trimmed.ends_with("\\..")
}

fn is_raw_dir_path(dst: &Path) -> bool {
    dst == Path::new(".")
        || dst == Path::new("..")
        || is_raw_dir_target(&dst.to_string_lossy())
}

fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    let mut ac = a.components();
    let mut bc = b.components();
    loop {
        match (ac.next(), bc.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if !x
                    .as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&y.as_os_str().to_string_lossy())
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn is_transient_win_lock(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(5 | 32 | 33))
}

#[cfg(windows)]
fn is_readonly_file(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_READONLY: u32 = 0x0001;
    fs::symlink_metadata(path)
        .is_ok_and(|m| (m.file_attributes() & FILE_ATTRIBUTE_READONLY) != 0)
}

fn rename_with_backoff(tmp_path: &Path, dst_path: &Path) -> io::Result<()> {
    let mut attempt = 0usize;
    loop {
        if let Ok(meta) = fs::symlink_metadata(dst_path) {
            if crate::shell::fence::is_reparse_or_symlink(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing atomic rename onto symlink/reparse point '{}'",
                        dst_path.display()
                    ),
                ));
            }
        }
        match fs::rename(tmp_path, dst_path) {
            Ok(()) => return Ok(()),
            Err(err) if is_transient_win_lock(&err) && attempt < RENAME_BACKOFF_MS.len() => {
                #[cfg(windows)]
                if err.raw_os_error() == Some(5) && is_readonly_file(dst_path) {
                    return Err(err);
                }
                std::thread::sleep(Duration::from_millis(RENAME_BACKOFF_MS[attempt]));
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempTestDir {
        path: PathBuf,
    }

    impl TempTestDir {
        fn new(tag: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fastsh_atomic_fs_{tag}_{}_{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn count_tmp_files(dir: &Path) -> usize {
        fn walk(dir: &Path, count: &mut usize) {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        walk(&p, count);
                    } else if p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.contains(".tmp."))
                    {
                        *count += 1;
                    }
                }
            }
        }
        let mut count = 0;
        walk(dir, &mut count);
        count
    }

    #[test]
    fn rejects_directory_and_invalid_targets_without_temp_files() {
        let dir = TempTestDir::new("dir_reject");
        let existing_sub = dir.path.join("subdir");
        fs::create_dir_all(&existing_sub).unwrap();

        // Empty path
        let err = SafeAtomicFile::create(Path::new(""), None, false)
            .err()
            .expect("empty path must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Literal `.` and `..`
        let err = SafeAtomicFile::create(Path::new("."), None, false)
            .err()
            .expect("dot path must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // `nonexistent_dir/.` must fail before creating `nonexistent_dir`
        let missing_dot = dir.path.join("nonexistent_dir").join(".");
        let err = SafeAtomicFile::create(&missing_dot, None, false)
            .err()
            .expect("nonexistent_dir/. must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!dir.path.join("nonexistent_dir").exists());

        // Existing directory without trailing slash
        let err = SafeAtomicFile::create(&existing_sub, None, false)
            .err()
            .expect("existing directory must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Trailing slash / backslash paths
        let trailing_slash = PathBuf::from(format!("{}/", existing_sub.display()));
        let err = SafeAtomicFile::create(&trailing_slash, None, false)
            .err()
            .expect("trailing slash path must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let missing_trailing = PathBuf::from(format!("{}\\new_sub\\", dir.path.display()));
        let err = SafeAtomicFile::create(&missing_trailing, None, false)
            .err()
            .expect("missing trailing backslash path must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!dir.path.join("new_sub").exists());

        assert_eq!(count_tmp_files(&dir.path), 0);
    }

    #[test]
    fn root_fence_rejects_escape_and_root_dir_itself() {
        let base = TempTestDir::new("root_fence");
        let root = base.path.join("sandbox");
        fs::create_dir_all(&root).unwrap();

        // Sibling escape via `..`
        let escape = root.join("..").join("outside.txt");
        let err = SafeAtomicFile::create(&escape, Some(&root), false)
            .err()
            .expect("escaping path must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(!base.path.join("outside.txt").exists());

        // Root directory itself
        let err = SafeAtomicFile::create(&root, Some(&root), false)
            .err()
            .expect("root directory itself must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        assert_eq!(count_tmp_files(&base.path), 0);
    }

    #[test]
    fn clean_create_and_atomic_overwrite_leave_zero_temp_files() {
        let dir = TempTestDir::new("create_overwrite");
        let target = dir.path.join("nested").join("output.txt");

        let resolved = write_atomic_safe(&target, b"first version\n", Some(&dir.path), false)
            .expect("initial create should succeed");
        assert_eq!(fs::read(&resolved).unwrap(), b"first version\n");
        assert_eq!(count_tmp_files(&dir.path), 0);

        let mut writer = SafeAtomicFile::with_capacity(&target, Some(&dir.path), false, 1024)
            .expect("overwrite should open temp file");
        writer.writer_mut().unwrap().write_all(b"second ").unwrap();
        writer.write_all(b"version\n").unwrap();
        writer.flush().unwrap();
        let resolved2 = writer.commit().expect("atomic overwrite should succeed");

        assert_eq!(fs::read(&resolved2).unwrap(), b"second version\n");
        assert_eq!(count_tmp_files(&dir.path), 0);
    }

    #[test]
    fn drop_without_commit_removes_temp_and_preserves_destination() {
        let dir = TempTestDir::new("drop_cleanup");
        let target = dir.path.join("keep.txt");
        fs::write(&target, b"original content\n").unwrap();

        let tmp_path_copy;
        {
            let mut writer = SafeAtomicFile::create(&target, Some(&dir.path), false)
                .expect("create temp for drop test");
            tmp_path_copy = writer.tmp_path.clone();
            assert!(tmp_path_copy.exists());
            writer.write_all(b"partial uncommitted\n").unwrap();
            writer.flush().unwrap();
        }

        assert!(
            !tmp_path_copy.exists(),
            "temp file should be removed on Drop without commit"
        );
        assert_eq!(count_tmp_files(&dir.path), 0);
        assert_eq!(fs::read(&target).unwrap(), b"original content\n");
    }

    #[test]
    fn write_atomic_safe_invalidates_workspace_cache() {
        let dir = TempTestDir::new("cache_inval");
        let canon_dir = crate::shell::canonicalize_clean(&dir.path).unwrap();
        let target = canon_dir.join("cached.txt");
        fs::write(&target, b"cached_v1\n").unwrap();

        let cache = crate::workspace_cache::global();
        let v1 = cache.read_file_verified(&target).unwrap();
        assert_eq!(&*v1, b"cached_v1\n");
        if cache.is_enabled() {
            assert!(
                cache.get_cached_bytes(&target).is_some(),
                "expected entry in LRU cache before atomic overwrite"
            );
        }

        write_atomic_safe(&target, b"cached_v2\n", None, true)
            .expect("write_atomic_safe should succeed");

        assert!(
            cache.get_cached_bytes(&target).is_none(),
            "LRU cache entry should be invalidated after write_atomic_safe"
        );
        let v2 = cache.read_file_verified(&target).unwrap();
        assert_eq!(&*v2, b"cached_v2\n");

        cache.unwatch_root(&canon_dir);
    }

    #[cfg(windows)]
    #[test]
    fn readonly_destination_fails_immediately_without_backoff() {
        let dir = TempTestDir::new("readonly_fast_fail");
        let target = dir.path.join("readonly.txt");
        fs::write(&target, b"locked").unwrap();
        let mut perms = fs::metadata(&target).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&target, perms).unwrap();

        let started = std::time::Instant::now();
        let err = write_atomic_safe(&target, b"new", None, false)
            .expect_err("readonly target must fail");
        let elapsed = started.elapsed();

        let mut perms = fs::metadata(&target).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(&target, perms);

        assert_eq!(err.raw_os_error(), Some(5));
        assert!(
            elapsed < Duration::from_millis(50),
            "readonly rename took {elapsed:?}, expected < 50ms"
        );
        assert_eq!(count_tmp_files(&dir.path), 0);
    }

    #[test]
    fn rejects_ads_and_windows_reserved_device_names() {
        let dir = TempTestDir::new("ads_reserved");

        for bad in ["file.txt:ads", "dir:stream\\out.txt", "CON.txt", "CON", "NUL", "com1.log", "LPT9"] {
            let candidate = dir.path.join(bad);
            let err = SafeAtomicFile::create(&candidate, None, false)
                .err()
                .unwrap_or_else(|| panic!("expected InvalidInput for '{bad}'"));
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "for '{bad}'");
        }
        assert_eq!(count_tmp_files(&dir.path), 0);
    }

    #[cfg(windows)]
    #[test]
    fn canonicalize_clean_preserves_verbatim_prefix_over_240_utf16() {
        let dir = TempTestDir::new("long_canon");
        let canon_base = crate::shell::canonicalize_clean(&dir.path).unwrap();
        let base_str = canon_base.to_string_lossy().to_string();
        let verbatim_base = if base_str.starts_with(r"\\?\") {
            base_str
        } else {
            format!(r"\\?\{base_str}")
        };

        let seg = "a".repeat(60);
        let long_dir = PathBuf::from(format!(r"{verbatim_base}\{seg}\{seg}\{seg}\{seg}"));
        fs::create_dir_all(&long_dir).expect("create long dir with verbatim prefix");
        let long_file = long_dir.join("target.txt");
        fs::write(&long_file, b"ok").expect("write long file");

        let cleaned = crate::shell::canonicalize_clean(&long_file).expect("canonicalize_clean");
        let cleaned_str = cleaned.to_string_lossy();
        assert!(
            cleaned_str.starts_with(r"\\?\"),
            "expected verbatim prefix to be preserved, got '{cleaned_str}'"
        );
        let stripped = cleaned_str.strip_prefix(r"\\?\").unwrap();
        assert!(stripped.encode_utf16().count() > 240);

        let _ = fs::remove_dir_all(PathBuf::from(verbatim_base));
    }

    #[test]
    fn write_atomic_durable_creates_and_overwrites_without_temp_files() {
        let dir = TempTestDir::new("durable_write");
        let target = dir.path.join("nested").join("config.json");

        let p1 = write_atomic_durable(&target, b"{\"v\":1}\n", Some(&dir.path), false)
            .expect("durable create should succeed");
        assert_eq!(fs::read(&p1).unwrap(), b"{\"v\":1}\n");
        assert_eq!(count_tmp_files(&dir.path), 0);

        let p2 = write_atomic_durable(&target, b"{\"v\":2}\n", Some(&dir.path), false)
            .expect("durable overwrite should succeed");
        assert_eq!(fs::read(&p2).unwrap(), b"{\"v\":2}\n");
        assert_eq!(count_tmp_files(&dir.path), 0);
    }
}
