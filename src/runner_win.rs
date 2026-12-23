use std::borrow::Cow;
use std::collections::hash_map::{DefaultHasher, RandomState};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, OsStr, OsString};
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::Read;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::session::Stream;
use crate::shell::OutputTap;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetHandleInformation, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING,
    ERROR_OPERATION_ABORTED, GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, STILL_ACTIVE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetVolumeInformationW, GetVolumePathNameW, ReadFile, WriteFile,
    FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_WRITE_ATTRIBUTES, OPEN_EXISTING, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
    JobObjectAssociateCompletionPortInformation, JobObjectBasicAccountingInformation,
    JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, CreatePipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentThreadStackLimits,
    GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcess, QueryFullProcessImageNameW,
    RegisterWaitForSingleObject, ResetEvent, ResumeThread, SetEvent, TerminateProcess,
    UnregisterWaitEx, UpdateProcThreadAttribute, WaitForMultipleObjects, WaitForSingleObject,
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
    INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    STARTUPINFOW, WT_EXECUTEONLYONCE,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetOverlappedResult, GetQueuedCompletionStatus,
    PostQueuedCompletionStatus, OVERLAPPED,
};

/// Stack the calling thread has not used yet.
pub(crate) fn free_stack_bytes() -> usize {
    let (mut low, mut high) = (0, 0);
    // SAFETY: both pointers are valid for the call, which only writes to them.
    unsafe { GetCurrentThreadStackLimits(&mut low, &mut high) };
    (&raw const low as usize).saturating_sub(low)
}

const WAIT_TIMEOUT_WIN32: u32 = 0x0000_0102;
const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u32 = 4;
const JOB_OBJECT_MSG_NEW_PROCESS: u32 = 6;
const JOB_OBJECT_MSG_EXIT_PROCESS: u32 = 7;
const JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS: u32 = 8;

const IOCP_KEY_JOB: usize = 1;
const IOCP_KEY_STDOUT: usize = 2;
const IOCP_KEY_STDERR: usize = 3;
const IOCP_KEY_ABORT: usize = 4;

pub(crate) const MAX_PIPE_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

/// When a bounded pipe capture truncates a valid UTF-8 stream mid-codepoint,
/// drop the trailing incomplete 1-3 byte sequence so `decode_vec_smart` stays
/// in UTF-8 mode instead of triggering whole-buffer legacy-fallback mojibake.
pub(crate) fn trim_truncated_utf8_tail(buf: &mut Vec<u8>) {
    if let Err(err) = std::str::from_utf8(buf) {
        if err.error_len().is_none() {
            buf.truncate(err.valid_up_to());
        }
    }
}
const MAX_WIN32_CMDLINE_UTF16: usize = 32_767;
const MAX_CMD_EXE_CHARS: usize = 8_191;

static PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Safe RAII wrapper around a Win32 `HANDLE`.
pub struct OwnedHandle(pub HANDLE);

unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = null_mut();
        }
    }
}

/// Creates an unnamed manual-reset Win32 event object (initially nonsignaled).
pub fn create_manual_reset_event() -> Result<OwnedHandle, String> {
    let h = unsafe { CreateEventW(null(), 1, 0, null()) };
    if h.is_null() {
        return Err(format!("CreateEventW failed: OS error {}", unsafe {
            GetLastError()
        }));
    }
    Ok(OwnedHandle(h))
}

/// Signals a Win32 event handle.
pub fn signal_event(handle: &OwnedHandle) {
    if handle.is_valid() {
        unsafe {
            SetEvent(handle.raw());
        }
    }
}

struct AttrListBuf {
    buf: Vec<usize>,
    _handles: Box<[HANDLE]>,
    initialized: bool,
}

impl AttrListBuf {
    fn new_with_handle_list(handles: &[HANDLE]) -> Result<Self, String> {
        let mut size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
        }
        if size == 0 {
            return Err("InitializeProcThreadAttributeList returned size 0".to_string());
        }
        let words = size.div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; words];
        let ptr = buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        let ok = unsafe { InitializeProcThreadAttributeList(ptr, 1, 0, &mut size) };
        if ok == 0 {
            return Err(format!(
                "InitializeProcThreadAttributeList failed: OS error {}",
                unsafe { GetLastError() }
            ));
        }
        let owned_handles: Box<[HANDLE]> = handles.to_vec().into_boxed_slice();
        let handles_ptr = owned_handles.as_ptr() as *const c_void;
        let handles_bytes = std::mem::size_of_val(owned_handles.as_ref());
        let mut list = Self {
            buf,
            _handles: owned_handles,
            initialized: true,
        };
        let ok = unsafe {
            UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles_ptr,
                handles_bytes,
                null_mut(),
                null(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "UpdateProcThreadAttribute failed: OS error {}",
                unsafe { GetLastError() }
            ));
        }
        Ok(list)
    }

    fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
    }
}

impl Drop for AttrListBuf {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                DeleteProcThreadAttributeList(self.as_mut_ptr());
            }
            self.initialized = false;
        }
    }
}

/// Live isolated process + Job Object + pipe handles (compat wrapper).
#[allow(dead_code)]
pub struct SpawnedProcess {
    pub job: OwnedHandle,
    pub process: OwnedHandle,
    pub pid: u32,
    pub stdin_write: Option<OwnedHandle>,
    pub stdout_read: Option<OwnedHandle>,
    pub stderr_read: Option<OwnedHandle>,
}

/// Result from `run_external`.
pub struct ExternalResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated_stdout_bytes: u64,
    pub truncated_stderr_bytes: u64,
    pub exit_code: i32,
    pub reaped_helpers: usize,
    pub timed_out: bool,
}

#[derive(Clone)]
struct CachedPathEntry {
    resolved: PathBuf,
    /// Directories checked (in search order up to and including the directory containing `resolved`)
    /// paired with their observed modification timestamp (ns) to detect shadowing/staleness.
    /// A program found on PATH is the same for every caller, so its entry is global
    /// (`store_cwd == ""`); one found in the current directory is stored for that directory only.
    prefix_dirs: Vec<(PathBuf, Option<u128>)>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct PathCacheKey {
    path_hash: u64,
    pathext_key: String,
    cwd_key: String,
    cmd_key: String,
}

trait PathCacheLookup {
    fn key_parts(&self) -> (u64, &str, &str, &str);
}

impl PathCacheLookup for PathCacheKey {
    fn key_parts(&self) -> (u64, &str, &str, &str) {
        (
            self.path_hash,
            &self.pathext_key,
            &self.cwd_key,
            &self.cmd_key,
        )
    }
}

impl<'a> std::borrow::Borrow<dyn PathCacheLookup + 'a> for PathCacheKey {
    fn borrow(&self) -> &(dyn PathCacheLookup + 'a) {
        self
    }
}

impl PartialEq for dyn PathCacheLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn PathCacheLookup + '_ {}

impl Hash for dyn PathCacheLookup + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

struct BorrowedPathKey<'a>(u64, &'a str, &'a str, &'a str);

impl PathCacheLookup for BorrowedPathKey<'_> {
    fn key_parts(&self) -> (u64, &str, &str, &str) {
        (self.0, self.1, self.2, self.3)
    }
}

type PathCacheMap = HashMap<PathCacheKey, CachedPathEntry>;

static PATH_CACHE: OnceLock<parking_lot::RwLock<PathCacheMap>> = OnceLock::new();
static ENV_CACHE: OnceLock<HashMap<OsString, OsString>> = OnceLock::new();

/// Returns a borrowed reference to the cached process environment snapshot (zero cloning).
pub fn cached_process_env_ref() -> &'static HashMap<OsString, OsString> {
    ENV_CACHE.get_or_init(|| std::env::vars_os().collect())
}

/// Returns a cached snapshot of the process environment to avoid scanning PEB on every job.
pub fn cached_process_env() -> HashMap<OsString, OsString> {
    cached_process_env_ref().clone()
}

fn hash_os_str(s: &OsStr) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn is_win32_runnable_ext(ext_with_dot_lower: &str) -> bool {
    matches!(ext_with_dot_lower, ".com" | ".exe" | ".bat" | ".cmd")
}

fn pathext_candidates(env: &HashMap<OsString, OsString>) -> Vec<String> {
    let raw_opt = env
        .iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATHEXT"))
        .map(|(_, v)| v.to_string_lossy().into_owned());
    let Some(raw) = raw_opt else {
        return vec![".com".into(), ".exe".into(), ".bat".into(), ".cmd".into()];
    };
    if raw.trim().is_empty() {
        return vec![".com".into(), ".exe".into(), ".bat".into(), ".cmd".into()];
    }
    let mut exts = Vec::new();
    for part in raw.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let dot = if trimmed.starts_with('.') {
            trimmed.to_ascii_lowercase()
        } else {
            format!(".{}", trimmed.to_ascii_lowercase())
        };
        if is_win32_runnable_ext(&dot) && !exts.contains(&dot) {
            exts.push(dot);
        }
    }
    exts
}

fn dir_mtime_ns(dir: &Path) -> Option<u128> {
    std::fs::metadata(dir)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|st| st.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
}

/// Two seconds is the coarsest file time in use (FAT). A time in the future counts as recent.
fn changed_just_now(mtime_ns: Option<u128>) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    mtime_ns.is_some_and(|t| t.saturating_add(2_000_000_000) > now)
}

/// What follows `#!` in the first line of a script. Empty for a `.sh` file without that line,
/// `None` for a file that is no script.
pub(crate) fn first_line(file: &Path) -> Option<String> {
    let mut start = Vec::new();
    let opened = std::fs::File::open(file).ok()?;
    opened.take(512).read_to_end(&mut start).ok()?;
    let line = start.split(|b| *b == b'\n').next()?;
    if let Some(command) = line.strip_prefix(b"#!") {
        return Some(String::from_utf8_lossy(command).trim().to_string());
    }
    let is_shell = file.extension().is_some_and(|ext| ext == "sh" || ext == "bash");
    is_shell.then(String::new)
}

/// Puts the interpreter in front of a script, because Windows itself starts only programs.
/// `typed` is the command as it was written, which becomes `$0`.
pub fn with_interpreter(
    typed: &str,
    exe: PathBuf,
    args: Vec<OsString>,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<(PathBuf, Vec<OsString>), String> {
    let ext = exe.extension().map(|ext| format!(".{}", ext.to_string_lossy().to_ascii_lowercase()));
    if ext.is_some_and(|ext| is_win32_runnable_ext(&ext)) {
        return Ok((exe, args));
    }
    let Some(line) = first_line(&exe) else {
        return Ok((exe, args));
    };
    let mut words = line.split_whitespace();
    let mut program = words.next().unwrap_or("bash");
    let base = |path: &str| path.rsplit(['/', '\\']).next().unwrap_or_default().to_string();
    if base(program) == "env" {
        program = words.find(|word| *word != "-S").unwrap_or("bash");
    }
    let name = base(program);
    let mut found = resolve_executable(OsStr::new(&name), cwd, env);
    if found.is_err() && name == "python3" {
        found = resolve_executable(OsStr::new("python"), cwd, env);
    }
    let found = found.map_err(|_| {
        format!("{typed}: {program}: bad interpreter: No such file or directory")
    })?;
    // A script found on PATH is named by its full path, as in Bash.
    let script = match typed.contains(['/', '\\']) {
        true => crate::shell::to_native_program_arg(typed).replace('\\', "/"),
        false => exe.to_string_lossy().replace('\\', "/"),
    };
    let mut all: Vec<OsString> = words.map(OsString::from).collect();
    all.push(script.into());
    all.extend(args);
    Ok((found, all))
}

fn resolve_candidate_in_dir(candidate: &Path, exts: &[String]) -> Option<PathBuf> {
    let ext_lower = candidate
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()));

    match ext_lower.as_deref() {
        Some(ext) if is_win32_runnable_ext(ext) => {
            if candidate.is_file() {
                return Some(candidate.to_path_buf());
            }
            for pathext in exts {
                let with_ext = PathBuf::from(format!("{}{}", candidate.display(), pathext));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
            None
        }
        _ => {
            // Extensionless or dotted non-runnable stem (e.g. `foo.bar` -> `foo.bar.cmd`):
            // check runnable PATHEXT targets before extensionless fallback.
            for pathext in exts {
                let with_ext = PathBuf::from(format!("{}{}", candidate.display(), pathext));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
            let runs = candidate.is_file() && (ext_lower.is_none() || first_line(candidate).is_some());
            runs.then(|| candidate.to_path_buf())
        }
    }
}

const PS_APPROVED_VERBS: &[&str] = &[
    "get", "set", "new", "remove", "copy", "move", "rename", "test", "resolve", "join", "split",
    "select", "where", "foreach", "measure", "sort", "group", "compare", "format", "out", "write",
    "read", "clear", "add", "invoke", "start", "stop", "restart", "convertto", "convertfrom",
    "export", "import", "expand", "compress", "enable", "disable",
];

const PS_COMMON_NOUNS: &[&str] = &[
    "childitem", "content", "item", "itemproperty", "location", "process", "service",
    "ciminstance", "wmiobject", "filehash", "command", "help", "date", "member", "object",
    "string", "table", "list", "file", "null", "host", "output", "path", "webrequest",
    "restmethod", "expression", "json", "csv",
];

fn looks_like_powershell_cmdlet(raw: &str) -> bool {
    let Some((verb, noun)) = raw.split_once('-') else {
        return false;
    };
    if noun.is_empty() || !noun.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    if !PS_APPROVED_VERBS.iter().any(|v| verb.eq_ignore_ascii_case(v)) {
        return false;
    }
    // Match PascalCase `<Verb>-<UpperNoun>` (e.g. `Expand-Archive`, `Test-NetConnection`) OR
    // common lowercase cmdlets (`get-childitem`) without false positives on Unix tools (`test-runner`).
    (verb.as_bytes()[0].is_ascii_uppercase() && noun.as_bytes()[0].is_ascii_uppercase())
        || PS_COMMON_NOUNS.iter().any(|n| noun.eq_ignore_ascii_case(n))
}

fn format_command_not_found(raw: &str) -> String {
    if looks_like_powershell_cmdlet(raw) {
        format!(
            "{raw}: command not found (PowerShell cmdlet — fastsh executes POSIX commands like ls, fd, rg, cat, jq; use POSIX built-ins or fall back to pwsh)"
        )
    } else {
        format!("{raw}: command not found")
    }
}

fn has_no_default_cwd_in_exe_path(env: &HashMap<OsString, OsString>) -> bool {
    env.keys()
        .any(|k| k.to_string_lossy().eq_ignore_ascii_case("NoDefaultCurrentDirectoryInExePath"))
}

/// Resolves a command name. A bare name means the program on PATH, then the tool of that name
/// shipped with Git for Windows (`base64`, `patch`, ...). The current directory is used only when
/// neither has a match (so `gradlew` works), unless `NoDefaultCurrentDirectoryInExePath` is set.
/// A name with a path separator means that file.
pub fn resolve_executable(
    cmd_name: &OsStr,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<PathBuf, String> {
    if cmd_name.eq_ignore_ascii_case("bash") || cmd_name.eq_ignore_ascii_case("bash.exe") {
        return git_bash::resolve(cmd_name, env);
    }
    resolve_on_path(cmd_name, cwd, env)
}

mod git_bash {
    use super::{
        format_command_not_found, pathext_candidates, resolve_candidate_in_dir, to_wide_null,
    };
    use std::collections::HashMap;
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Component, Path, PathBuf, Prefix};
    use std::ptr::null_mut;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ,
        RRF_SUBKEY_WOW6432KEY,
    };

    fn registry_value(hive: HKEY, key: &str, name: &str, view: u32) -> Option<OsString> {
        let key = to_wide_null(OsStr::new(key));
        let name = to_wide_null(OsStr::new(name));
        let mut buf = vec![0u16; 32_768];
        let mut bytes = (buf.len() * 2) as u32;
        let result = unsafe {
            RegGetValueW(
                hive,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ | view,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if result != 0 {
            return None;
        }
        let units = buf.get(..bytes as usize / 2)?.strip_suffix(&[0])?;
        (!units.is_empty() && !units.contains(&0)).then(|| OsString::from_wide(units))
    }

    fn has_wsl_distribution() -> bool {
        registry_value(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Lxss",
            "DefaultDistribution",
            0,
        )
        .is_some()
    }

    fn is_wsl_launcher(path: &Path) -> bool {
        path.parent().and_then(Path::file_name).is_some_and(|dir| {
            dir.eq_ignore_ascii_case("System32") || dir.eq_ignore_ascii_case("WindowsApps")
        })
    }

    // A PATH entry is not authority to run an executable one or two directories
    // above it. Only inspect local paths without parent traversal or junctions.
    fn local_file(path: &Path) -> bool {
        if !path.is_absolute()
            || !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            || path.components().any(|c| match c {
                Component::ParentDir => true,
                Component::Normal(name) => {
                    let name = name.to_string_lossy();
                    name.ends_with(['.', ' ']) || name.contains(':')
                }
                _ => false,
            })
        {
            return false;
        }
        let mut part = PathBuf::new();
        for component in path.components() {
            part.push(component);
            if !matches!(component, Component::Normal(_)) {
                continue;
            }
            let Ok(meta) = part.symlink_metadata() else {
                return false;
            };
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || (part == path && !meta.is_file())
            {
                return false;
            }
        }
        true
    }

    fn launcher(root: &Path) -> Option<PathBuf> {
        let bash = root.join(r"bin\bash.exe");
        (local_file(&bash) && local_file(&root.join(r"usr\bin\msys-2.0.dll"))).then_some(bash)
    }

    fn beside_git(dir: &Path, prefixes: &[PathBuf]) -> Option<PathBuf> {
        let parent = dir.parent()?;
        let name = dir.file_name()?;
        let root = if name.eq_ignore_ascii_case("bin")
            && parent.file_name().is_some_and(|p| {
                p.eq_ignore_ascii_case("mingw64") || p.eq_ignore_ascii_case("mingw32")
            }) {
            parent.parent()?
        } else if name.eq_ignore_ascii_case("cmd") || name.eq_ignore_ascii_case("bin") {
            parent
        } else {
            return None;
        };
        let trusted = prefixes.iter().any(|prefix| {
            let mut parts = root.iter();
            prefix.is_absolute()
                && prefix
                    .iter()
                    .all(|p| parts.next().is_some_and(|s| s.eq_ignore_ascii_case(p)))
                && parts.next().is_some()
        });
        if !trusted || !local_file(&dir.join("git.exe")) {
            return None;
        }
        launcher(root)
    }

    fn discover(dirs: &[PathBuf]) -> Option<PathBuf> {
        for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            for view in [0, RRF_SUBKEY_WOW6432KEY] {
                if let Some(bash) =
                    registry_value(hive, r"Software\GitForWindows", "InstallPath", view)
                        .and_then(|root| launcher(Path::new(&root)))
                {
                    return Some(bash);
                }
            }
        }
        // Do not let inline command environment assignments redefine trusted roots.
        let mut prefixes: Vec<_> = ["ProgramFiles", "ProgramFiles(x86)"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .collect();
        if let Some(local) = std::env::var_os("LocalAppData") {
            prefixes.push(PathBuf::from(local).join("Programs"));
        }
        for prefix in &prefixes {
            if let Some(bash) = launcher(&prefix.join("Git")) {
                return Some(bash);
            }
        }
        if let Some(home) = std::env::var_os("USERPROFILE") {
            prefixes.push(PathBuf::from(home).join(r"scoop\apps\git"));
        }
        if let Some(data) = std::env::var_os("ProgramData") {
            prefixes.push(PathBuf::from(data).join("chocolatey"));
        }
        dirs.iter().find_map(|dir| beside_git(dir, &prefixes))
    }

    /// How long a located (or missing) installation is trusted before looking again.
    const ROOT_TTL: Duration = Duration::from_secs(30);

    /// The installation directory. `dirs` are the PATH directories and `path_hash` identifies them.
    fn install_root(path_hash: u64, dirs: &[PathBuf]) -> Option<PathBuf> {
        type RootCache = HashMap<u64, (Instant, Option<PathBuf>)>;
        static CACHE: OnceLock<parking_lot::Mutex<RootCache>> = OnceLock::new();
        let cache = CACHE.get_or_init(Default::default);
        if let Some((at, root)) = cache.lock().get(&path_hash) {
            if at.elapsed() < ROOT_TTL {
                return root.clone();
            }
        }
        let root = discover(dirs).and_then(|bash| Some(bash.parent()?.parent()?.to_path_buf()));
        let mut guard = cache.lock();
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert(path_hash, (Instant::now(), root.clone()));
        root
    }

    /// The program that Git for Windows ships under the bare name `cmd`.
    pub(super) fn tool(cmd: &OsStr, path_hash: u64, dirs: &[PathBuf]) -> Option<PathBuf> {
        tool_in(&install_root(path_hash, dirs)?, cmd)
    }

    fn tool_in(root: &Path, cmd: &OsStr) -> Option<PathBuf> {
        let mut file = cmd.to_ascii_lowercase();
        if Path::new(&file).extension().is_none_or(|ext| ext != "exe") {
            file.push(".exe");
        }
        // The shells in `bin` are launchers that also give their children the Unix tools.
        let subdirs: &[&str] = if file == "sh.exe" || file == "bash.exe" {
            &["bin"]
        } else {
            &[
                r"usr\bin",
                r"mingw64\bin",
                r"ucrt64\bin",
                r"clangarm64\bin",
                r"mingw32\bin",
            ]
        };
        subdirs
            .iter()
            .map(|sub| root.join(sub).join(&file))
            .find(|path| path.is_file() && local_file(path))
    }

    pub(super) fn resolve(
        cmd: &OsStr,
        env: &HashMap<OsString, OsString>,
    ) -> Result<PathBuf, String> {
        let dirs: Vec<_> = env
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
            .into_iter()
            .flat_map(|(_, path)| std::env::split_paths(path))
            .filter(|dir| dir.is_absolute())
            .collect();
        let exts = pathext_candidates(env);
        select(cmd, &dirs, &exts, has_wsl_distribution, discover)
    }

    fn select(
        cmd: &OsStr,
        dirs: &[PathBuf],
        exts: &[String],
        wsl_installed: impl Fn() -> bool,
        fallback: impl FnOnce(&[PathBuf]) -> Option<PathBuf>,
    ) -> Result<PathBuf, String> {
        let mut wsl = None;
        for dir in dirs {
            if let Some(path) = resolve_candidate_in_dir(&dir.join(cmd), exts) {
                if !is_wsl_launcher(&path) || wsl_installed() {
                    return Ok(path);
                }
                wsl.get_or_insert(path);
            }
        }
        fallback(dirs)
            .or(wsl)
            .ok_or_else(|| format_command_not_found(&cmd.to_string_lossy()))
    }
    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn tools_come_from_the_installation_directories_only() {
            use std::fs;
            let root =
                std::env::temp_dir().join(format!("fastsh_git_tools_{}", std::process::id()));
            for file in [
                r"bin\sh.exe",
                r"usr\bin\sh.exe",
                r"usr\bin\both.exe",
                r"mingw64\bin\both.exe",
                r"mingw64\bin\native.exe",
                r"ucrt64\bin\newer.exe",
                r"usr\bin\script",
                r"usr\bin\batch.cmd",
                r"cmd\elsewhere.exe",
            ] {
                let path = root.join(file);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, []).unwrap();
            }
            let find = |name: &str| {
                let hit = tool_in(&root, OsStr::new(name))?;
                Some(
                    hit.strip_prefix(&root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                )
            };
            for (name, want) in [
                ("sh", Some(r"bin\sh.exe")),
                ("both", Some(r"usr\bin\both.exe")),
                ("BOTH.EXE", Some(r"usr\bin\both.exe")),
                ("native", Some(r"mingw64\bin\native.exe")),
                ("newer", Some(r"ucrt64\bin\newer.exe")),
                ("script", None),
                ("batch", None),
                ("batch.cmd", None),
                ("elsewhere", None),
                ("absent", None),
            ] {
                assert_eq!(find(name).as_deref(), want, "{name}");
            }
            fs::remove_dir_all(root).unwrap();
        }

        #[test]
        fn git_tools_come_after_path_and_before_the_current_directory() {
            use super::super::{resolve_all_executables, resolve_executable};
            use std::fs;
            let Some(git) =
                discover(&[]).and_then(|b| tool_in(b.parent()?.parent()?, OsStr::new("base64")))
            else {
                eprintln!("skipping live check: Git for Windows not installed");
                return;
            };
            let base =
                std::env::temp_dir().join(format!("fastsh_git_order_{}", std::process::id()));
            let (cwd, bin) = (base.join("cwd"), base.join("bin"));
            fs::create_dir_all(&cwd).unwrap();
            fs::create_dir_all(&bin).unwrap();
            for file in ["base64.cmd", "base64.exe", "projecttool.cmd"] {
                fs::write(cwd.join(file), []).unwrap();
            }
            let env = HashMap::from([(OsString::from("PATH"), bin.clone().into_os_string())]);
            let find = |name: &str| resolve_executable(OsStr::new(name), &cwd, &env);

            // Cold and warm.
            for _ in 0..2 {
                assert_eq!(find("base64").unwrap(), git);
                assert_eq!(find("projecttool").unwrap(), cwd.join("projecttool.cmd"));
                assert!(find("no-such-tool")
                    .unwrap_err()
                    .contains("command not found"));
            }
            assert!(find("./base64").unwrap().starts_with(&cwd));
            let all = resolve_all_executables(OsStr::new("base64"), &cwd, &env);
            assert_eq!(all[0], git);
            assert!(
                all.len() == 3 && all[1..].iter().all(|p| p.starts_with(&cwd)),
                "{all:?}"
            );

            // A program that later appears on PATH wins, also when it came in the same clock tick
            // as the directory itself.
            let set_time = |time| {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
                fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(&bin)
                    .unwrap()
                    .set_modified(time)
                    .unwrap();
            };
            let tick = fs::metadata(&bin).unwrap().modified().unwrap();
            let own = bin.join("base64.cmd");
            // The warm entry is checked by the directory's modified time, which moves in ticks.
            std::thread::sleep(std::time::Duration::from_millis(20));
            fs::write(&own, []).unwrap();
            set_time(tick);
            assert_eq!(find("base64").unwrap(), own);

            // The same with an entry that was kept because the directory was old.
            fs::remove_file(&own).unwrap();
            set_time(tick - std::time::Duration::from_secs(3600));
            assert_eq!(find("base64").unwrap(), git);
            assert_eq!(find("base64").unwrap(), git);
            fs::write(&own, []).unwrap();
            assert_eq!(find("base64").unwrap(), own);
            fs::remove_dir_all(base).unwrap();
        }

        #[test]
        fn bare_bash_only_falls_back_to_trusted_installs_without_a_usable_path_hit() {
            use std::fs;
            let base = std::env::temp_dir().join(format!("fastsh_bash_{}", std::process::id()));
            let touch = |rel: &str| {
                let path = base.join(rel);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, []).unwrap();
                path
            };
            let allowed = [base.join("Programs")];
            let launcher_path = touch(r"Programs\Git\bin\bash.exe");
            let cmd = touch(r"Programs\Git\cmd\git.exe");
            let cmd = cmd.parent().unwrap();
            assert!(beside_git(cmd, &allowed).is_none(), "missing MSYS DLL");
            touch(r"Programs\Git\usr\bin\msys-2.0.dll");
            touch(r"Programs\Git\mingw64\bin\git.exe");
            let wsl = touch(r"System32\bash.exe");
            let own = touch(r"tools\bash.exe");
            let choose = |name: &str, dirs: &[&str], installed| {
                let dirs: Vec<_> = dirs.iter().map(|d| base.join(d)).collect();
                select(
                    OsStr::new(name),
                    &dirs,
                    &[".exe".into()],
                    || installed,
                    |paths| paths.iter().find_map(|d| beside_git(d, &allowed)),
                )
                .ok()
            };
            assert_eq!(
                choose("bash", &[r"Programs\Git\cmd"], false),
                Some(launcher_path.clone())
            );
            assert_eq!(
                choose("bash.exe", &[r"Programs\Git\mingw64\bin"], false),
                Some(launcher_path.clone())
            );
            assert_eq!(
                choose("bash", &["tools", r"Programs\Git\cmd"], false),
                Some(own)
            );
            assert_eq!(choose("bash", &["System32"], false), Some(wsl.clone()));
            assert_eq!(
                choose("bash", &["System32", r"Programs\Git\cmd"], true),
                Some(wsl)
            );
            assert_eq!(
                choose("bash", &["System32", r"Programs\Git\cmd"], false),
                Some(launcher_path)
            );

            for root in ["planted", "ProgramsFake", "ProgramData", ""] {
                let dir = base.join(root);
                for file in [r"bin\bash.exe", r"cmd\git.exe", r"usr\bin\msys-2.0.dll"] {
                    let file = dir.join(file);
                    fs::create_dir_all(file.parent().unwrap()).unwrap();
                    fs::write(file, []).unwrap();
                }
                assert!(beside_git(&dir.join("cmd"), &allowed).is_none());
            }
            assert!(beside_git(&base.join(r"Programs\..\planted\cmd"), &allowed).is_none());
            let link = base.join(r"Programs\Link");
            if std::os::windows::fs::symlink_dir(base.join("planted"), &link).is_ok() {
                assert!(beside_git(&link.join("cmd"), &allowed).is_none());
                fs::remove_dir(link).unwrap();
            }
            let env = HashMap::from([
                (
                    OsString::from("PATH"),
                    base.join(r"planted\cmd").into_os_string(),
                ),
                (
                    OsString::from("ProgramFiles"),
                    base.clone().into_os_string(),
                ),
            ]);
            let cwd = base.join(r"planted\bin");
            // Real registry/fixed installs may exist. Neither the cwd nor its sibling should win.
            if let Ok(resolved) = super::super::resolve_executable(OsStr::new("bash"), &cwd, &env) {
                assert!(!resolved.starts_with(&base));
            }
            if let Ok(resolved) = super::super::resolve_executable(OsStr::new("sh"), &cwd, &env) {
                assert!(!resolved.starts_with(&base));
            }
            fs::remove_dir_all(base).unwrap();
        }
    }
}

/// Whether `exe`, found for a name without a path, is a file of the current directory that PATH
/// does not offer.
pub(crate) fn only_in_cwd(exe: &Path, cwd: &Path, env: &HashMap<OsString, OsString>) -> bool {
    let path_var = env
        .iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.as_os_str());
    exe.parent() == Some(cwd) && !path_search_dirs(path_var, cwd).iter().any(|dir| dir == cwd)
}

/// A name with a `:` that is not the one of `C:\`: `C:tool` means a folder nobody sees, and
/// `file:stream` hides a program behind an ordinary file.
fn has_stray_colon(native: &str) -> bool {
    let path = native
        .strip_prefix(r"\\?\")
        .or_else(|| native.strip_prefix(r"\\.\"))
        .unwrap_or(native);
    match path.as_bytes() {
        [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic() => path[2..].contains(':'),
        _ => path.contains(':'),
    }
}

fn native_name(raw: &str) -> String {
    let mut native = raw.replace('/', "\\");
    if matches!(raw.as_bytes(), [b'/', drive, b'/', ..] if drive.is_ascii_alphabetic()) {
        native.replace_range(..2, &format!("{}:", raw[1..2].to_ascii_uppercase()));
    }
    native
}

/// The status a shell gives a command it could not start: 127 not found, 126 a folder.
pub fn unresolved_status(message: &str) -> i32 {
    if message.contains("command not found") {
        127
    } else if message.ends_with(IS_A_DIRECTORY) {
        126
    } else {
        1
    }
}

const IS_A_DIRECTORY: &str = ": Is a directory";

/// The program that a name with a path means. As in Git Bash, `/c/dir/tool` is on drive C and
/// `/usr/bin/tool` is the one that comes with Git for Windows.
fn named_file(
    raw: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    exts: &[String],
) -> Option<PathBuf> {
    let native = native_name(raw);
    if has_stray_colon(&native) {
        return None;
    }
    let hit = resolve_candidate_in_dir(&cwd.join(native), exts);
    hit.or_else(|| {
        let (folder, name) = raw.rsplit_once('/')?;
        if !matches!(folder, "/bin" | "/usr/bin" | "/mingw64/bin") {
            return None;
        }
        let path_var = env
            .iter()
            .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.as_os_str());
        let hash = path_var.map(hash_os_str).unwrap_or(0);
        git_bash::tool(OsStr::new(name), hash, &path_search_dirs(path_var, cwd))
    })
}

fn resolve_on_path(
    cmd_name: &OsStr,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<PathBuf, String> {
    let raw = cmd_name.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err(format!("{}: command not found", raw));
    }
    let exts = pathext_candidates(env);
    if raw.contains(['/', '\\', ':']) {
        return named_file(&raw, cwd, env, &exts).ok_or_else(|| {
            if cwd.join(native_name(&raw)).is_dir() {
                format!("{raw}{IS_A_DIRECTORY}")
            } else {
                format!("{raw}: command not found")
            }
        });
    }

    let skip_default_cwd = has_no_default_cwd_in_exe_path(env);
    let path_var = env
        .iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.as_os_str());
    let path_hash = path_var.map(hash_os_str).unwrap_or(0);
    let pathext_key = if skip_default_cwd {
        format!("nocwd:{}", exts.join(";"))
    } else {
        exts.join(";")
    };
    let path_has_relative = path_var
        .map(|pv| {
            std::env::split_paths(pv)
                .any(|seg| !seg.as_os_str().is_empty() && seg.is_relative())
        })
        .unwrap_or(false);
    let cwd_key = cwd.to_string_lossy().to_ascii_lowercase();
    let cmd_key = raw.to_ascii_lowercase();
    let cache = PATH_CACHE.get_or_init(|| parking_lot::RwLock::new(HashMap::new()));

    // Phase 1: short read-lock RAM lookup (zero disk syscalls while locked).
    let candidate_hit: Option<(bool, CachedPathEntry)> = {
        let guard = cache.read();
        let cwd_lookup = BorrowedPathKey(path_hash, &pathext_key, &cwd_key, &cmd_key);
        if let Some(entry) = guard.get(&cwd_lookup as &dyn PathCacheLookup) {
            Some((true, entry.clone()))
        } else if !path_has_relative {
            let global_lookup = BorrowedPathKey(path_hash, &pathext_key, "", &cmd_key);
            guard
                .get(&global_lookup as &dyn PathCacheLookup)
                .map(|entry| (false, entry.clone()))
        } else {
            None
        }
    };

    // Phase 2: lock-free disk stat validation.
    if let Some((is_cwd_specific, entry)) = candidate_hit {
        let dirs_fresh = entry
            .prefix_dirs
            .iter()
            .all(|(dir, old_mt)| dir_mtime_ns(dir) == *old_mt);
        if dirs_fresh && entry.resolved.is_file() {
            return Ok(entry.resolved);
        }
        let mut guard = cache.write();
        let stale_key = PathCacheKey {
            path_hash,
            pathext_key: pathext_key.clone(),
            cwd_key: if is_cwd_specific {
                cwd_key.clone()
            } else {
                String::new()
            },
            cmd_key: cmd_key.clone(),
        };
        guard.remove(&stale_key);
    }

    let path_dirs = path_search_dirs(path_var, cwd);
    let mut prefix_dirs: Vec<(PathBuf, Option<u128>)> = Vec::new();
    let mut found = path_dirs.iter().find_map(|dir| {
        prefix_dirs.push((dir.clone(), dir_mtime_ns(dir)));
        resolve_candidate_in_dir(&dir.join(cmd_name), &exts)
    });
    if found.is_none() {
        found = git_bash::tool(cmd_name, path_hash, &path_dirs);
    }
    let same_everywhere = found.is_some();
    if found.is_none() && !skip_default_cwd && !path_dirs.iter().any(|d| d == cwd) {
        prefix_dirs.push((cwd.to_path_buf(), dir_mtime_ns(cwd)));
        found = resolve_candidate_in_dir(&cwd.join(cmd_name), &exts);
    }
    let resolved = found.ok_or_else(|| format_command_not_found(&raw))?;

    // A program added in the same clock tick as the last change of its directory leaves the
    // directory's time as it was, so an answer from a directory changed just now is not kept.
    if !prefix_dirs.iter().any(|(_, mtime)| changed_just_now(*mtime)) {
        let mut guard = cache.write();
        if guard.len() >= 256 {
            guard.clear();
        }
        let is_global = same_everywhere && !path_has_relative;
        let store_cwd = if is_global { String::new() } else { cwd_key };
        guard.insert(
            PathCacheKey {
                path_hash,
                pathext_key,
                cwd_key: store_cwd,
                cmd_key,
            },
            CachedPathEntry {
                resolved: resolved.clone(),
                prefix_dirs,
            },
        );
    }
    Ok(resolved)
}

/// The directories named by PATH in order, without duplicates (relative ones below `cwd`).
fn path_search_dirs(path_var: Option<&OsStr>, cwd: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for seg in path_var.into_iter().flat_map(std::env::split_paths) {
        if seg.as_os_str().is_empty() {
            continue;
        }
        let dir = if seg.is_absolute() {
            seg
        } else {
            cwd.join(seg)
        };
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// Resolves ALL matching external executables on `PATH`, then the one shipped with Git for
/// Windows, then those in `cwd` (for `which -a`).
pub fn resolve_all_executables(
    cmd_name: &OsStr,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Vec<PathBuf> {
    let raw = cmd_name.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Vec::new();
    }
    let exts = pathext_candidates(env);
    if raw.contains(['/', '\\', ':']) {
        return named_file(&raw, cwd, env, &exts).into_iter().collect();
    }

    let skip_default_cwd = has_no_default_cwd_in_exe_path(env);
    let path_var = env
        .iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.as_os_str());
    let path_dirs = path_search_dirs(path_var, cwd);
    let git_tool = git_bash::tool(cmd_name, path_var.map(hash_os_str).unwrap_or(0), &path_dirs);
    let in_dir = |dir: &Path| -> Vec<PathBuf> {
        let candidate = dir.join(cmd_name);
        let ext_lower = candidate
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()));
        let with_exts = exts
            .iter()
            .map(|pathext| PathBuf::from(format!("{}{}", candidate.display(), pathext)));
        match ext_lower.as_deref() {
            Some(ext) if is_win32_runnable_ext(ext) => std::iter::once(candidate.clone())
                .chain(with_exts)
                .collect(),
            Some(_) => with_exts.collect(),
            None => with_exts.chain([candidate.clone()]).collect(),
        }
    };
    let mut candidates: Vec<PathBuf> = path_dirs.iter().flat_map(|dir| in_dir(dir)).collect();
    candidates.extend(git_tool);
    if !skip_default_cwd {
        candidates.extend(in_dir(cwd));
    }
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    candidates.retain(|p| p.is_file() && seen.insert(p.to_string_lossy().to_ascii_lowercase()));
    candidates
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn append_quoted_arg(out: &mut String, arg: &OsStr) {
    let s = arg.to_string_lossy();
    let needs_quotes = s.is_empty() || s.chars().any(|c| c == ' ' || c == '\t' || c == '"');
    if !needs_quotes {
        out.push_str(&s);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in s.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

fn has_embedded_nul(s: &OsStr) -> bool {
    s.encode_wide().any(|u| u == 0)
}

mod msys_args {
    //! Command-line encoding for MSYS2 programs (Git for Windows `bash`, `sed`, `printf`, ...).
    //!
    //! When a native process starts an MSYS program, `msys-2.0.dll` splits the command line itself
    //! and runs every argument holding a quote or glob character through its `glob()`. That differs
    //! from the MSVC rules in two ways, and neither reports an error:
    //!
    //! 1. Inside double quotes `\\` collapses to `\`, so `"a\\b"` arrives as `a\b`.
    //! 2. The pattern buffer holds 8,186 characters and the rest is dropped. A longer
    //!    `bash -c` script is cut short, usually exiting 0 with no output.
    //!
    //! Doubling backslashes inside quotes fixes the first. For the second, a long `bash -c` script is
    //! passed in pieces and rejoined with `eval`; any other oversized argument is an error.

    use std::borrow::Cow;
    use std::collections::HashMap;
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;
    use std::time::SystemTime;

    const MSYS_DLL: &str = "msys-2.0.dll";

    /// Longest quoted argument (UTF-16 units), just under the real 8,186-character limit.
    const MAX_QUOTED_UNITS: usize = 8_000;

    pub(super) fn is_msys_program(program: &Path) -> bool {
        type CacheKey = (PathBuf, u64, SystemTime);
        static CACHE: OnceLock<parking_lot::RwLock<HashMap<CacheKey, bool>>> = OnceLock::new();
        let Ok(meta) = program.metadata() else {
            return false;
        };
        let Ok(modified) = meta.modified() else {
            return detect_msys_program(program);
        };
        let key = (program.to_path_buf(), meta.len(), modified);
        let cache = CACHE.get_or_init(Default::default);
        if let Some(&hit) = cache.read().get(&key) {
            return hit;
        }
        let detected = detect_msys_program(program);
        let mut guard = cache.write();
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(key, detected);
        detected
    }

    fn detect_msys_program(program: &Path) -> bool {
        let Some(dir) = program.parent() else {
            return false;
        };
        if dir.join(MSYS_DLL).is_file() {
            // Native programs can live next to the DLL, so check that this one imports it.
            return std::fs::read(program)
                .is_ok_and(|image| memchr::memmem::find(&image, MSYS_DLL.as_bytes()).is_some());
        }
        // `<Git>\bin\bash.exe` is a native launcher that forwards its raw command line to
        // `<Git>\usr\bin\bash.exe`.
        is_posix_shell(program)
            && dir
                .parent()
                .is_some_and(|root| root.join("usr").join("bin").join(MSYS_DLL).is_file())
    }

    fn is_posix_shell(program: &Path) -> bool {
        program
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("bash") || s.eq_ignore_ascii_case("sh"))
    }

    /// The built-ins and Windows programs read /tmp at the root of the current
    /// drive, the tools of Git for Windows read their own mount of that name.
    /// A file named in an argument is taken from the place where it is. Text
    /// that only looks like a path stays as it is. A script stays as it is too:
    /// two attempts to move single files inside scripts broke globs, later
    /// calls and text, because Git Bash has one /tmp of its own.
    pub(super) fn path_args<'a>(
        program: &Path,
        args: &'a [OsString],
        cwd: &Path,
    ) -> Cow<'a, [OsString]> {
        let mut mapped = Cow::Borrowed(args);
        let tool = program.file_stem().unwrap_or_default();
        let is = |name: &str| tool.eq_ignore_ascii_case(name);
        // The operands of ssh belong to the other computer.
        if is("ssh") {
            return mapped;
        }
        let script = is_posix_shell(program)
            .then(|| shell_script_index(args))
            .flatten();
        let mut filter = ["grep", "egrep", "fgrep", "sed", "awk", "gawk"].iter().any(|t| is(t));
        for (i, arg) in args.iter().enumerate() {
            let Some(s) = arg.to_str() else { continue };
            if Some(i) == script {
                continue;
            }
            // The first operand of these is a pattern or a program.
            if filter && !s.starts_with('-') {
                filter = false;
                continue;
            }
            let path = s
                .split_once('=')
                .filter(|(k, _)| k.starts_with("--") || (is("dd") && matches!(*k, "if" | "of")))
                .map_or(s, |(_, v)| v);
            let option = &s[..s.len() - path.len()];
            if path == "/tmp" || path.starts_with("/tmp/") {
                if let Some(drive) = tmp_on_drive(path, cwd, is("tar") || is("dd")) {
                    mapped.to_mut()[i] = format!("{option}/{drive}{path}").into();
                }
            } else if is("tar")
                && matches!(path.as_bytes(), [d, b':', b'/', ..] if d.is_ascii_alphabetic())
            {
                // GNU tar takes the colon of a Windows path for the name of another computer.
                let drive = path.as_bytes()[0].to_ascii_lowercase() as char;
                mapped.to_mut()[i] = format!("{option}/{drive}{}", &path[2..]).into();
            }
        }
        mapped
    }

    /// The drive letter when `/tmp/...` means the file on the current drive.
    /// `new_files` is for tools whose operands are always paths: a name that
    /// does not exist yet is made where the built-ins look for it.
    fn tmp_on_drive(path: &str, cwd: &Path, new_files: bool) -> Option<char> {
        let Some(std::path::Component::Prefix(prefix)) = cwd.components().next() else {
            return None;
        };
        let (std::path::Prefix::Disk(d) | std::path::Prefix::VerbatimDisk(d)) = prefix.kind()
        else {
            return None;
        };
        let drive = d.to_ascii_lowercase() as char;
        let name = path["/tmp".len()..].trim_matches('/');
        if name.is_empty() {
            return new_files.then_some(drive);
        }
        let on_drive = PathBuf::from(format!("{drive}:/tmp"));
        let in_git = std::env::temp_dir();
        let time = |p: PathBuf| p.metadata().and_then(|m| m.modified()).ok();
        let here = match (time(on_drive.join(name)), time(in_git.join(name))) {
            (Some(a), Some(b)) => a >= b,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => {
                let folder = Path::new(name).parent().unwrap_or(Path::new(""));
                new_files && (on_drive.join(folder).is_dir() || !in_git.join(folder).is_dir())
            }
        };
        here.then_some(drive)
    }

    /// Rewrites an oversized `bash -c` script so that no single argument exceeds the limit.
    pub(super) fn split_long_shell_script<'a>(
        program: &Path,
        args: &'a [OsString],
    ) -> Cow<'a, [OsString]> {
        if !is_posix_shell(program) {
            return Cow::Borrowed(args);
        }
        let Some(script_idx) = shell_script_index(args) else {
            return Cow::Borrowed(args);
        };
        let script = &args[script_idx];
        if script.encode_wide().count() <= MAX_QUOTED_UNITS {
            return Cow::Borrowed(args);
        }

        let chunks = split_by_utf16(script, MAX_QUOTED_UNITS);
        // `"..."` expands before `eval` runs the `shift`, so the script sees its own `$0` and `$@`,
        // and no variable or temp file is left behind.
        let mut loader = format!("eval \"shift {};", chunks.len());
        for i in 1..=chunks.len() {
            loader.push_str(&format!("${{{i}}}"));
        }
        loader.push('"');

        let mut out = args[..script_idx].to_vec();
        out.push(loader.into());
        // `$0`: the caller's, or the shell's own name as when no operand follows the script.
        out.push(args.get(script_idx + 1).cloned().unwrap_or_else(|| {
            program
                .file_stem()
                .map(OsString::from)
                .unwrap_or_else(|| "bash".into())
        }));
        out.extend(chunks);
        out.extend(args.iter().skip(script_idx + 2).cloned());
        Cow::Owned(out)
    }

    /// Index of the script operand when the options include `-c` (also `-lc`, `-c -o pipefail`, ...).
    fn shell_script_index(args: &[OsString]) -> Option<usize> {
        let mut has_c = false;
        let mut i = 0;
        while let Some(arg) = args.get(i) {
            let arg = arg.to_string_lossy();
            if arg == "--" || arg == "-" {
                i += 1;
                break;
            }
            if arg.starts_with("--") {
                i += if arg == "--rcfile" || arg == "--init-file" {
                    2
                } else {
                    1
                };
                continue;
            }
            let Some(flags) = arg.strip_prefix(['-', '+']).filter(|f| !f.is_empty()) else {
                break;
            };
            has_c |= arg.starts_with('-') && flags.contains('c');
            // Each `o` / `O` takes its value from the following arguments.
            i += 1 + flags.chars().filter(|c| matches!(c, 'o' | 'O')).count();
        }
        (has_c && i < args.len()).then_some(i)
    }

    fn split_by_utf16(script: &OsStr, max_units: usize) -> Vec<OsString> {
        let wide: Vec<_> = script.encode_wide().collect();
        let mut rest = wide.as_slice();
        let mut chunks = Vec::new();
        while rest.len() > max_units {
            let mut end = max_units;
            if (0xd800..=0xdbff).contains(&rest[end - 1]) && (0xdc00..=0xdfff).contains(&rest[end])
            {
                end -= 1;
            }
            chunks.push(OsString::from_wide(&rest[..end]));
            rest = &rest[end..];
        }
        chunks.push(OsString::from_wide(rest));
        chunks
    }

    /// MSYS expands a leading @ as a response file. Leave simple UNC paths unquoted
    /// to avoid sending them through glob(), which may contact the remote host.
    pub(super) fn append_msys_arg(out: &mut Vec<u16>, arg: &OsStr) -> Result<(), String> {
        let bytes = arg.as_encoded_bytes();
        let quote = bytes.is_empty()
            || bytes.starts_with(b"@")
            || bytes.iter().any(|&c| {
                c.is_ascii_whitespace()
                    || matches!(c, b'"' | b'\'' | b'*' | b'?' | b'[' | b'{' | b'}' | b'(' | b')' | b'~')
            });
        if !quote {
            out.extend(arg.encode_wide());
            return Ok(());
        }
        let units = arg.encode_wide().count();
        if units > MAX_QUOTED_UNITS {
            return Err(format!(
                "argument of {units} UTF-16 units is too long for MSYS2/Git for Windows and would be truncated near 8,186. Pass it via stdin or a file"
            ));
        }
        let slash = u16::from(b'\\');
        let delimiter = u16::from(b'"');
        out.push(delimiter);
        for unit in arg.encode_wide() {
            if unit == slash || unit == delimiter {
                out.push(slash);
            }
            out.push(unit);
        }
        out.push(delimiter);
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::runner_win::run_external;
        use std::sync::atomic::AtomicBool;

        fn os(args: &[&str]) -> Vec<OsString> {
            args.iter().map(OsString::from).collect()
        }

        /// `(bin\bash.exe launcher, usr\bin directory)`, or `None` without Git for Windows.
        fn git_for_windows() -> Option<(PathBuf, PathBuf)> {
            let root = PathBuf::from(std::env::var_os("ProgramFiles")?).join("Git");
            let launcher = root.join("bin").join("bash.exe");
            let usr_bin = root.join("usr").join("bin");
            if launcher.is_file() && usr_bin.join(MSYS_DLL).is_file() {
                Some((launcher, usr_bin))
            } else {
                eprintln!("skipping live check: Git for Windows not installed");
                None
            }
        }

        fn run(program: &Path, args: &[OsString]) -> (String, String, i32) {
            let env = std::env::vars_os().collect();
            let res = run_external(
                program,
                args,
                &std::env::temp_dir(),
                &env,
                None::<std::io::Empty>,
                None,
                &AtomicBool::new(false),
                None,
            )
            .unwrap();
            (
                String::from_utf8(res.stdout).unwrap(),
                String::from_utf8_lossy(&res.stderr).into_owned(),
                res.exit_code,
            )
        }

        #[test]
        fn a_tmp_argument_goes_to_the_place_of_the_file() {
            let cwd = std::env::current_dir().unwrap();
            let drive = cwd.to_string_lossy().chars().next().unwrap();
            let drive = drive.to_ascii_lowercase();
            let id = std::process::id();
            let (here, git) = (format!("fsh_here_{id}"), format!("fsh_git_{id}"));
            let root = PathBuf::from(format!("{drive}:/tmp"));
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join(&here), "a").unwrap();
            std::fs::write(std::env::temp_dir().join(&git), "b").unwrap();
            let map = |program: &str, args: &[&str]| -> Vec<String> {
                let args: Vec<_> = args.iter().map(OsString::from).collect();
                path_args(Path::new(program), &args, &cwd)
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect()
            };
            let (h, g) = (format!("/tmp/{here}"), format!("/tmp/{git}"));
            let new = format!("/tmp/fsh_new_{id}");
            let moved = format!("/{drive}{h}");
            let script = format!("cat {h}");

            assert_eq!(map("perl.exe", &["-e", "x", &h, &g]), ["-e", "x", &moved, &g]);
            assert_eq!(map("bash.exe", &[&h, &new]), [moved.as_str(), &new]);
            // A script, a pattern, a label, a remote path and a longer name are text.
            assert_eq!(map("bash.exe", &["-c", &script, "_", &h]), ["-c", &script, "_", &moved]);
            for (program, args) in [
                ("grep.exe", vec!["-P", "/tmp/a", "log"]),
                ("sed.exe", vec!["-ne", "/tmp/p"]),
                ("diff.exe", vec!["--label", "/tmp/a", "--label=/tmp/b"]),
                ("ssh.exe", vec!["host", "cat", &h]),
                ("grep.exe", vec!["-P", &h, "log"]),
                ("xxd.exe", vec!["/tmp", "/tmpfile", "open('/tmp/a')"]),
            ] {
                assert_eq!(map(program, &args), args);
            }
            assert_eq!(map("grep.exe", &["-P", "x", &h]), ["-P", "x", &moved]);
            // Every operand of tar is a path, also of an archive it makes.
            assert_eq!(
                map("tar.exe", &["-C", "/tmp", "-f", &new, &format!("--file={g}"), "C:/temp/x"]),
                ["-C", &format!("/{drive}/tmp"), "-f", &format!("/{drive}{new}"), &format!("--file={g}"), "/c/temp/x"]
            );
            std::fs::remove_file(root.join(&here)).unwrap();
            std::fs::remove_file(std::env::temp_dir().join(&git)).unwrap();
        }

        #[test]
        fn finds_script_operand_after_shell_options() {
            for (args, expected) in [
                (&["-c", "s"][..], Some(1)),
                (&["-lc", "s", "name"], Some(1)),
                (&["-c", "-o", "pipefail", "s"], Some(3)),
                (&["-euo", "pipefail", "-c", "s"], Some(3)),
                (&["--norc", "--rcfile", "f", "-c", "s"], Some(4)),
                (&["-c", "--", "-s"], Some(2)),
                (&["+e", "-c", "s"], Some(2)),
                (&["script.sh", "-c", "s"], None),
                (&["-x", "script.sh"], None),
                (&["+c", "s"], None),
                (&["-c"], None),
                (&[], None),
            ] {
                assert_eq!(shell_script_index(&os(args)), expected, "{args:?}");
            }
        }

        #[test]
        fn splits_only_long_shell_scripts() {
            let bash = Path::new(r"C:\Git\bin\bash.exe");
            let at_limit = "x".repeat(MAX_QUOTED_UNITS);
            let long = "x".repeat(MAX_QUOTED_UNITS + 1);
            for (program, args) in [
                (bash, os(&["-c", &at_limit])),
                (bash, os(&["script.sh", &long])),
                (Path::new(r"C:\Git\usr\bin\printf.exe"), os(&["-c", &long])),
            ] {
                assert!(matches!(
                    split_long_shell_script(program, &args),
                    Cow::Borrowed(_)
                ));
            }

            let args = os(&["-c", &long]);
            assert_eq!(
                split_long_shell_script(bash, &args).as_ref(),
                os(&["-c", r#"eval "shift 2;${1}${2}""#, "bash", &at_limit, "x"]).as_slice()
            );
            let args = os(&["-c", &long, "name", "arg"]);
            assert_eq!(
                split_long_shell_script(bash, &args).as_ref(),
                os(&[
                    "-c",
                    r#"eval "shift 2;${1}${2}""#,
                    "name",
                    &at_limit,
                    "x",
                    "arg"
                ])
                .as_slice()
            );
        }

        #[test]
        fn chunks_respect_limit_and_surrogate_pairs() {
            let s = "a😀".repeat(10);
            let chunks = split_by_utf16(OsStr::new(&s), 4);
            assert_eq!(
                chunks
                    .iter()
                    .map(|c| c.to_str().unwrap())
                    .collect::<String>(),
                s
            );
            assert!(chunks.iter().all(|c| c.encode_wide().count() <= 4));
        }

        #[test]
        fn quotes_for_msys_and_rejects_truncation() {
            for (arg, expected) in [
                ("plain-arg=1", "plain-arg=1"),
                ("", r#""""#),
                (r"a\\b c", r#""a\\\\b c""#),
                (r#"a\"b"#, r#""a\\\"b""#),
                (r"C:\a dir\", r#""C:\\a dir\\""#),
                (r"\\server\share", r"\\server\share"),
                ("user@host", "user@host"),
                ("@file", r#""@file""#),
                ("*.md", r#""*.md""#),
                ("a\nb", "\"a\nb\""),
            ] {
                let mut out = Vec::new();
                append_msys_arg(&mut out, OsStr::new(arg)).unwrap();
                assert_eq!(String::from_utf16(&out).unwrap(), expected, "{arg:?}");
            }
            let mut out = Vec::new();
            assert!(append_msys_arg(&mut out, OsStr::new(&"x ".repeat(MAX_QUOTED_UNITS))).is_err());
            assert!(append_msys_arg(&mut out, OsStr::new(&"x*".repeat(MAX_QUOTED_UNITS))).is_err());
            // Arguments that need no quotes are not limited.
            assert!(
                append_msys_arg(&mut out, OsStr::new(&"x".repeat(MAX_QUOTED_UNITS * 2))).is_ok()
            );
        }

        #[test]
        fn quoted_arguments_preserve_unpaired_utf16_units() {
            let mut out = Vec::new();
            append_msys_arg(&mut out, &OsString::from_wide(&[64, 0xd800, 32, 0xdc00])).unwrap();
            assert_eq!(out, [34, 64, 0xd800, 32, 0xdc00, 34]);
        }

        #[test]
        fn replacing_an_executable_invalidates_msys_detection() {
            use std::fs::{self, File};
            use std::time::Duration;
            let dir = std::env::temp_dir().join(format!("fastsh_msys_{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            let exe = dir.join("tool.exe");
            fs::write(dir.join(MSYS_DLL), []).unwrap();
            fs::write(&exe, MSYS_DLL).unwrap();
            assert!(is_msys_program(&exe));
            let modified = exe.metadata().unwrap().modified().unwrap();
            fs::write(&exe, "x".repeat(MSYS_DLL.len())).unwrap();
            File::options()
                .write(true)
                .open(&exe)
                .unwrap()
                .set_modified(modified + Duration::from_secs(5))
                .unwrap();
            assert!(!is_msys_program(&exe));
            fs::write(&exe, format!("more{MSYS_DLL}")).unwrap();
            File::options()
                .write(true)
                .open(&exe)
                .unwrap()
                .set_modified(modified + Duration::from_secs(5))
                .unwrap();
            assert!(is_msys_program(&exe));
            fs::remove_dir_all(dir).unwrap();
        }

        #[test]
        fn detects_msys_programs() {
            assert!(!is_msys_program(Path::new(r"C:\Windows\System32\cmd.exe")));
            assert!(!is_msys_program(Path::new(r"C:\Windows\System32\bash.exe")));
            let Some((launcher, usr_bin)) = git_for_windows() else {
                return;
            };
            assert!(is_msys_program(&launcher));
            assert!(is_msys_program(&usr_bin.join("bash.exe")));
            assert!(is_msys_program(&usr_bin.join("printf.exe")));
            assert!(!is_msys_program(&launcher.with_file_name("git.exe")));
        }

        #[test]
        fn live_arguments_arrive_byte_exact() {
            let Some((launcher, usr_bin)) = git_for_windows() else {
                return;
            };
            let mut values: Vec<String> = [
                "",
                " ",
                "'",
                "*",
                "?",
                "~",
                "~ x",
                "*.md",
                "@/etc/passwd",
                "@/etc/passwd x",
                "{a,b}",
                "[a-z]",
                "$HOME `id`",
                "a\tb",
                "a\nb",
                "a\r\nb",
                "\"q\" 'z'",
                r"C:\Users\x y\",
                r"\\srv\share",
                "中文 é 😀",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            // A leading `\\name` would look up a network host, so these start with a letter.
            for prefix in ["a", "a "] {
                for n in 1..=5 {
                    for suffix in ["", "b", "\"", "'", " ", "*", "n x"] {
                        values.push(format!("{prefix}{}{suffix}", r"\".repeat(n)));
                    }
                }
            }
            values.push("x ".repeat(MAX_QUOTED_UNITS / 2));
            values.push(r"\ ".repeat(MAX_QUOTED_UNITS / 2));
            let expected: String = values.iter().map(|v| format!("<{v}>")).collect();

            for bash in [&launcher, &usr_bin.join("bash.exe")] {
                let mut args = os(&["-c", r#"printf '<%s>' "$@""#, "name"]);
                args.extend(values[..values.len() - 2].iter().map(OsString::from));
                let short: String = values[..values.len() - 2]
                    .iter()
                    .map(|v| format!("<{v}>"))
                    .collect();
                assert_eq!(run(bash, &args).0, short, "{}", bash.display());
            }
            let mut args = os(&["<%s>"]);
            args.extend(values.iter().map(OsString::from));
            assert_eq!(run(&usr_bin.join("printf.exe"), &args).0, expected);
        }

        #[test]
        fn live_long_scripts_run_completely() {
            let Some((launcher, usr_bin)) = git_for_windows() else {
                return;
            };
            for bash in [&launcher, &usr_bin.join("bash.exe")] {
                for units in [8_001, 9_000, 24_000, 30_000] {
                    let body = "é".repeat(units - 200);
                    let script = format!(
                        "# comment\nLC_ALL=C.UTF-8; v='{body}'\nprintf '%s|' \"${{#v}}\" \"$0\" \"$#\" \"$@\" 'a\\\\b' \"$LINENO\"\nexit 7"
                    );
                    let (out, err, code) =
                        run(bash, &os(&["-c", &script, "name", "one", "two words"]));
                    assert_eq!(
                        out,
                        format!("{}|name|2|one|two words|a\\\\b|3|", units - 200),
                        "{err}"
                    );
                    assert_eq!(code, 7);
                }
            }
        }
    }
}

/// Whether `program` reads `/x` as an option: the tools of Windows itself and those for building.
fn takes_slash_switches(program: &Path) -> bool {
    let name = program.file_stem().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut folders = program.iter();
    let ships_with_windows = Path::new(&windows)
        .iter()
        .all(|part| folders.next().is_some_and(|folder| folder.eq_ignore_ascii_case(part)));
    let unix_style = ["bash", "curl", "py", "pyw", "scp", "sftp", "ssh", "tar", "wsl"];
    let build_tools = [
        "cl", "csc", "devenv", "dumpbin", "editbin", "iscc", "lib", "link", "makensis", "midl",
        "ml", "ml64", "msbuild", "mt", "nmake", "rc", "signtool", "vbc", "vstest.console",
    ];
    (ships_with_windows && !unix_style.contains(&name.as_str()))
        || build_tools.contains(&name.as_str())
}

/// `cmd //c` as people write it for Git Bash, which would take `/c` for a drive: `/c`.
fn escaped_switch(arg: &OsStr) -> Option<OsString> {
    let switch = arg.to_str()?.strip_prefix('/')?;
    let name = switch.strip_prefix('/')?;
    let starts_well = name.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '?');
    (starts_well && !name.contains(['/', '\\'])).then(|| switch.into())
}

fn build_command_line(program: &Path, args: &[OsString], cwd: &Path) -> Result<Vec<u16>, String> {
    if has_embedded_nul(program.as_os_str()) {
        return Err("program path contains embedded NUL".to_string());
    }
    if args.iter().any(|arg| has_embedded_nul(arg)) {
        return Err("process argument contains embedded NUL".to_string());
    }
    let mut cmdline = String::new();
    append_quoted_arg(&mut cmdline, program.as_os_str());
    let wide: Vec<u16> = if msys_args::is_msys_program(program) {
        let mut wide: Vec<u16> = cmdline.encode_utf16().collect();
        let mapped = msys_args::path_args(program, args, cwd);
        for arg in msys_args::split_long_shell_script(program, &mapped).iter() {
            wide.push(u16::from(b' '));
            msys_args::append_msys_arg(&mut wide, arg)?;
        }
        wide.push(0);
        wide
    } else {
        let takes_switches = takes_slash_switches(program);
        for arg in args {
            cmdline.push(' ');
            let switch = takes_switches.then(|| escaped_switch(arg)).flatten();
            append_quoted_arg(&mut cmdline, switch.as_deref().unwrap_or(arg));
        }
        cmdline.encode_utf16().chain(std::iter::once(0)).collect()
    };
    if wide.len() > MAX_WIN32_CMDLINE_UTF16 {
        return Err(format!(
            "command line exceeds Win32 32,767 UTF-16 limit ({} units)",
            wide.len()
        ));
    }
    Ok(wide)
}

fn append_cmd_batch_arg(out: &mut String, arg: &OsStr) -> Result<(), String> {
    if has_embedded_nul(arg) {
        return Err("batch script argument contains embedded NUL".to_string());
    }
    let s = arg.to_string_lossy();
    if s.contains(['"', '\r', '\n', '\0']) {
        return Err(
            "batch (.cmd/.bat) script shim argument contains unsupported quote, newline, or NUL; invoke the underlying .exe directly or avoid embedded quotes"
                .to_string(),
        );
    }
    let has_cmd_meta = s
        .chars()
        .any(|c| matches!(c, '&' | '|' | '<' | '>' | '(' | ')' | '^' | '%' | '!'));
    let needs_quotes = s.is_empty()
        || has_cmd_meta
        || s.chars().any(|c| matches!(c, ' ' | '\t' | ';' | ',' | '='));
    if !needs_quotes {
        out.push_str(&s);
        return Ok(());
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in s.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '%' {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            // Neutralize %VAR% expansion inside cmd.exe /d /s /c without altering downstream argv.
            out.push_str("%%cd:~,%");
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    Ok(())
}

fn build_cmd_batch_command_line(
    comspec: &Path,
    script: &Path,
    args: &[OsString],
) -> Result<Vec<u16>, String> {
    if has_embedded_nul(comspec.as_os_str()) || has_embedded_nul(script.as_os_str()) {
        return Err("batch script or comspec path contains embedded NUL".to_string());
    }
    let comspec_s = comspec.as_os_str().to_string_lossy();
    if comspec_s.contains(['"', '\r', '\n', '\0']) {
        return Err("comspec path contains invalid characters".to_string());
    }
    let script_s = script.as_os_str().to_string_lossy();
    if script_s.contains(['"', '\r', '\n', '\0']) {
        return Err("batch script path contains invalid characters".to_string());
    }
    let mut inner = String::new();
    append_cmd_batch_arg(&mut inner, script.as_os_str())?;
    if !inner.starts_with('"') {
        // Always quote the batch script path in the inner command line.
        let mut quoted = String::with_capacity(inner.len() + 2);
        quoted.push('"');
        quoted.push_str(&inner);
        quoted.push('"');
        inner = quoted;
    }
    for a in args {
        inner.push(' ');
        append_cmd_batch_arg(&mut inner, a)?;
    }

    let mut cmdline = String::new();
    append_quoted_arg(&mut cmdline, comspec.as_os_str());
    cmdline.push_str(" /d /s /c \"");
    cmdline.push_str(&inner);
    cmdline.push('"');
    let utf16_chars = cmdline.encode_utf16().count();
    if utf16_chars > MAX_CMD_EXE_CHARS {
        return Err(format!(
            "batch command line exceeds cmd.exe 8,191-char limit ({utf16_chars} chars)"
        ));
    }
    let wide: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
    if wide.len() > MAX_WIN32_CMDLINE_UTF16 {
        return Err(format!(
            "batch command line exceeds Win32 32,767 UTF-16 limit ({} units)",
            wide.len()
        ));
    }
    Ok(wide)
}

struct CachedEnvBlock {
    snapshot: Vec<(OsString, OsString)>,
    block: Arc<Vec<u16>>,
}

fn build_env_block_cached(env: &HashMap<OsString, OsString>) -> Arc<Vec<u16>> {
    if std::ptr::eq(env, cached_process_env_ref()) {
        static DEFAULT_ENV_BLOCK: OnceLock<Arc<Vec<u16>>> = OnceLock::new();
        return DEFAULT_ENV_BLOCK
            .get_or_init(|| Arc::new(build_env_block(env)))
            .clone();
    }
    static ENV_BLOCK_CACHE: OnceLock<parking_lot::Mutex<Option<CachedEnvBlock>>> = OnceLock::new();
    let cache = ENV_BLOCK_CACHE.get_or_init(|| parking_lot::Mutex::new(None));
    {
        let guard = cache.lock();
        if let Some(entry) = guard.as_ref() {
            if entry.snapshot.len() == env.len()
                && entry
                    .snapshot
                    .iter()
                    .all(|(k, v)| env.get(k).is_some_and(|ev| ev == v))
            {
                return entry.block.clone();
            }
        }
    }
    let built = Arc::new(build_env_block(env));
    let snapshot: Vec<(OsString, OsString)> = env
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    *cache.lock() = Some(CachedEnvBlock {
        snapshot,
        block: built.clone(),
    });
    built
}

fn build_env_block(env: &HashMap<OsString, OsString>) -> Vec<u16> {
    let mut dedup: HashMap<String, (OsString, OsString)> = HashMap::with_capacity(env.len());
    for (k, v) in env {
        let ks = k.to_string_lossy();
        let vs = v.to_string_lossy();
        if ks.is_empty() || ks.contains('\0') || vs.contains('\0') {
            continue;
        }
        // Windows reserves leading '=' (e.g. `=C:`), reject '=' anywhere else in the key.
        if ks.bytes().skip(1).any(|b| b == b'=') {
            continue;
        }
        let upper = ks.to_ascii_uppercase();
        dedup.insert(upper, (k.clone(), v.clone()));
    }
    let mut pairs: Vec<(String, OsString, OsString)> = dedup
        .into_iter()
        .map(|(upper, (k, v))| (upper, k, v))
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut block: Vec<u16> = Vec::with_capacity(4096);
    for (_, k, v) in pairs {
        block.extend(k.encode_wide());
        block.push(b'=' as u16);
        block.extend(v.encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn create_pipe_pair() -> Result<(OwnedHandle, OwnedHandle), String> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 0,
    };
    let mut read_h: HANDLE = null_mut();
    let mut write_h: HANDLE = null_mut();
    let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 64 * 1024) };
    if ok == 0 {
        return Err(format!("CreatePipe failed: OS error {}", unsafe {
            GetLastError()
        }));
    }
    Ok((OwnedHandle(read_h), OwnedHandle(write_h)))
}

enum PipeDirection {
    Inbound,
    Outbound,
}

/// Returns the overlapped parent server and the synchronous, inheritable child client.
fn create_overlapped_pipe_pair(
    direction: PipeDirection,
) -> Result<(OwnedHandle, OwnedHandle, String), String> {
    let (access, client_access) = match direction {
        PipeDirection::Inbound => (PIPE_ACCESS_INBOUND, GENERIC_WRITE),
        PipeDirection::Outbound => (PIPE_ACCESS_OUTBOUND, GENERIC_READ | FILE_WRITE_ATTRIBUTES),
    };
    let pid = std::process::id();
    let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand = RandomState::new().build_hasher().finish();
    let pipe_name = format!(r"\\.\pipe\fastsh-{pid}-{seq}-{rand:016x}");
    let pipe_w = to_wide_null(OsStr::new(&pipe_name));

    let sa_server = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 0,
    };
    let server_raw = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            access | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            &sa_server,
        )
    };
    if server_raw.is_null() || server_raw == INVALID_HANDLE_VALUE {
        return Err(format!("CreateNamedPipeW failed: OS error {}", unsafe {
            GetLastError()
        }));
    }
    let server = OwnedHandle(server_raw);

    let sa_client = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let client_raw = unsafe {
        CreateFileW(
            pipe_w.as_ptr(),
            client_access,
            0,
            &sa_client,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if client_raw.is_null() || client_raw == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateFileW(pipe client) failed: OS error {}",
            unsafe { GetLastError() }
        ));
    }
    let client = OwnedHandle(client_raw);

    // Ensure the single pipe instance is connected before binding the server handle to IOCP.
    const ERROR_PIPE_CONNECTED_WIN32: u32 = 535;
    let conn_evt = create_manual_reset_event()?;
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = conn_evt.raw();
    let ok = unsafe { ConnectNamedPipe(server.raw(), &mut ov) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_PIPE_CONNECTED_WIN32 {
            if err == windows_sys::Win32::Foundation::ERROR_IO_PENDING {
                let mut dummy: u32 = 0;
                if unsafe { GetOverlappedResult(server.raw(), &ov, &mut dummy, 1) } == 0 {
                    return Err(format!(
                        "GetOverlappedResult(ConnectNamedPipe) failed: OS error {}",
                        unsafe { GetLastError() }
                    ));
                }
            } else {
                return Err(format!("ConnectNamedPipe failed: OS error {err}"));
            }
        }
    }

    Ok((server, client, pipe_name))
}

fn set_inheritable(handle: &OwnedHandle) -> Result<(), String> {
    let ok = unsafe { SetHandleInformation(handle.raw(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    if ok == 0 {
        return Err(format!("SetHandleInformation failed: OS error {}", unsafe {
            GetLastError()
        }));
    }
    Ok(())
}

fn resolve_comspec(env: &HashMap<OsString, OsString>) -> PathBuf {
    env.iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("COMSPEC"))
        .map(|(_, v)| PathBuf::from(v))
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"))
}

fn is_cmd_exe(program: &Path) -> bool {
    program.file_name().is_some_and(|name| {
        name.eq_ignore_ascii_case("cmd.exe") || name.eq_ignore_ascii_case("cmd")
    })
}

mod cmd_lookup {
    //! Bare names inside cmd.exe follow the same rule as elsewhere in fastsh: the current directory
    //! is used only when PATH has no match. cmd.exe can only search the current directory first or
    //! not at all, so its command line decides which of the two applies.

    use super::{path_search_dirs, pathext_candidates, resolve_candidate_in_dir};
    use std::collections::HashMap;
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};

    /// Holds the text when a whole cmd script is run (see `shell::route_win`).
    const SCRIPT_VAR: &str = "FASTSH_CMD_TEXT";
    const MAX_SCRIPT_BYTES: u64 = 256 * 1024;

    /// True when cmd.exe should search PATH only: always, unless the command line names a program
    /// that is found only in the current directory, or a batch file inside it.
    pub(super) fn path_only(
        cmdline: &[u16],
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
    ) -> bool {
        let line = String::from_utf16_lossy(cmdline);
        let mut names = Names {
            cwd,
            dir: cwd.to_path_buf(),
            path_var: env
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
                .map(|(_, v)| v.as_os_str()),
            exts: pathext_candidates(env),
            on_path_too: false,
            only_here: false,
        };
        let line = line.trim_end_matches('\0');
        match env.get(OsStr::new(SCRIPT_VAR)) {
            Some(text) if line.contains(SCRIPT_VAR) => {
                let text = text.to_string_lossy();
                names.scan(script_file_text(&text).as_deref().unwrap_or(&text));
            }
            _ => names.scan_commands(line),
        }
        names.on_path_too || !names.only_here
    }

    /// The content of the temporary file that holds a script of several lines.
    fn script_file_text(text: &str) -> Option<String> {
        let path = Path::new(text.trim_matches('"'));
        let ours = path.file_name()?.to_str()?.starts_with("fastsh-script-")
            && path.starts_with(std::env::temp_dir());
        if !ours || path.metadata().ok()?.len() > MAX_SCRIPT_BYTES {
            return None;
        }
        Some(String::from_utf8_lossy(&std::fs::read(path).ok()?).into_owned())
    }

    struct Names<'a> {
        cwd: &'a Path,
        /// The directory after the `cd` commands seen so far.
        dir: PathBuf,
        path_var: Option<&'a OsStr>,
        exts: Vec<String>,
        /// A name exists in the current directory and on PATH.
        on_path_too: bool,
        /// A name exists in the current directory and not on PATH.
        only_here: bool,
    }

    impl Names<'_> {
        /// Looks at the command text that follows `/c`.
        fn scan(&mut self, text: &str) {
            self.scan_commands(self.without_outer_quotes(text));
        }

        fn scan_commands(&mut self, mut rest: &str) {
            while !rest.is_empty() {
                let (words, end) = first_command(rest);
                let first = words.first().map_or("", |w| w.text.trim_start_matches('@'));
                let lower = first.to_ascii_lowercase();
                let is_cmd = matches!(lower.rsplit(['\\', '/']).next(), Some("cmd" | "cmd.exe"));
                match lower.as_str() {
                    _ if is_cmd => {
                        let run = words.iter().find(|w| {
                            w.text.eq_ignore_ascii_case("/c") || w.text.eq_ignore_ascii_case("/k")
                        });
                        if let Some(run) = run {
                            return self.scan(&rest[run.end..]);
                        }
                        self.name(first);
                    }
                    "cd" | "chdir" | "pushd" => self.change_dir(&words[1..]),
                    "call" | "start" | "if" | "else" | "for" | "do" => {
                        for word in &words[1..] {
                            self.name(&word.text);
                        }
                    }
                    _ => self.name(first),
                }
                rest = &rest[end..];
            }
        }

        /// cmd.exe drops the first and the last quote of its command, unless they only enclose the
        /// path of a program.
        fn without_outer_quotes<'t>(&self, text: &'t str) -> &'t str {
            let text = text.trim();
            let Some(inner) = text.strip_prefix('"') else {
                return text;
            };
            let Some(last) = inner.rfind('"') else {
                return inner;
            };
            let quoted = &inner[..last];
            let is_program = || {
                resolve_candidate_in_dir(&self.dir.join(quoted), &self.exts).is_some()
                    || last + 1 < inner.len()
            };
            if !quoted.contains('"') && is_program() {
                return text;
            }
            // The text after the last quote holds arguments only.
            quoted
        }

        fn change_dir(&mut self, args: &[Word]) {
            let target = args
                .iter()
                .filter(|w| !w.text.eq_ignore_ascii_case("/d"))
                .map(|w| w.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            for target in [target.as_str(), target.trim_matches('\\')] {
                let dir = self.dir.join(target.replace('/', "\\"));
                if !target.is_empty() && dir.is_dir() {
                    self.dir = dir;
                    return;
                }
            }
        }

        fn name(&mut self, name: &str) {
            let name = name.trim_start_matches('@');
            if name.is_empty() || name.contains(['%', '!', '*', '?', '\0']) {
                return;
            }
            let is_path = name.contains(['\\', '/', ':']);
            let here = self.dir.join(name.replace('/', "\\"));
            let Some(hit) = resolve_candidate_in_dir(&here, &self.exts) else {
                return;
            };
            let Some(ext) = hit.extension() else {
                return;
            };
            if is_path {
                let batch = ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat");
                self.only_here |= batch && is_inside(&hit, self.cwd);
            } else if path_search_dirs(self.path_var, &self.dir)
                .iter()
                .any(|dir| {
                    resolve_candidate_in_dir(&dir.join(name), &self.exts)
                        .is_some_and(|p| p.extension().is_some())
                })
            {
                self.on_path_too = true;
            } else {
                self.only_here = true;
            }
        }
    }

    fn is_inside(file: &Path, dir: &Path) -> bool {
        let (Ok(file), Ok(dir)) = (std::path::absolute(file), std::path::absolute(dir)) else {
            return false;
        };
        let mut parts = file.components();
        dir.components().all(|d| {
            parts
                .next()
                .is_some_and(|f| f.as_os_str().eq_ignore_ascii_case(d.as_os_str()))
        })
    }

    struct Word {
        text: String,
        /// Offset just after the word in the scanned text.
        end: usize,
    }

    /// The words of the first command in `text`, without quotes and redirections, and the offset
    /// where the next command starts.
    fn first_command(text: &str) -> (Vec<Word>, usize) {
        let mut words: Vec<Word> = Vec::new();
        let mut word: Option<String> = None;
        let (mut quoted, mut skip_target) = (false, false);
        let mut chars = text.char_indices();
        let mut finish = |word: &mut Option<String>, skip: &mut bool, end: usize| {
            if let Some(text) = word.take() {
                if !std::mem::take(skip) {
                    words.push(Word { text, end });
                }
            }
        };
        let mut next = text.len();
        while let Some((at, c)) = chars.next() {
            match c {
                '"' => {
                    quoted = !quoted;
                    word.get_or_insert_default();
                }
                _ if quoted && !matches!(c, '\r' | '\n') => word.get_or_insert_default().push(c),
                '^' => {
                    if let Some((_, escaped)) = chars.next() {
                        word.get_or_insert_default().push(escaped);
                    }
                }
                '&' | '|' | '(' | ')' | '\r' | '\n' => {
                    finish(&mut word, &mut skip_target, at);
                    next = at + 1;
                    break;
                }
                '<' | '>' => {
                    finish(&mut word, &mut skip_target, at);
                    skip_target = true;
                }
                ',' | ';' | '=' => finish(&mut word, &mut skip_target, at),
                _ if c.is_whitespace() => finish(&mut word, &mut skip_target, at),
                _ => word.get_or_insert_default().push(c),
            }
        }
        finish(&mut word, &mut skip_target, text.len());
        (words, next)
    }

    #[cfg(test)]
    mod tests {
        use super::super::run_external;
        use super::*;
        use std::sync::atomic::AtomicBool;

        struct Fixture {
            base: PathBuf,
            cwd: PathBuf,
            env: HashMap<OsString, OsString>,
        }

        /// `tool` and the wrapper `shim` are on PATH. The current directory has its own `tool.cmd`,
        /// `build.bat` and `sub dir\inner.bat`.
        fn fixture(name: &str) -> Fixture {
            let base =
                std::env::temp_dir().join(format!("fsh_cmdlook_{name}_{}", std::process::id()));
            let (bin, cwd) = (base.join("bin"), base.join("cwd"));
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::create_dir_all(cwd.join("sub dir")).unwrap();
            for (file, body) in [
                (bin.join("tool.cmd"), "@echo TOOL-PATH"),
                (bin.join("shim.cmd"), "@call tool"),
                (cwd.join("tool.cmd"), "@echo TOOL-HERE"),
                (cwd.join("build.bat"), "@echo BUILD %1"),
                (cwd.join("sub dir").join("inner.bat"), "@echo INNER"),
            ] {
                std::fs::write(file, format!("{body}\r\n")).unwrap();
            }
            let mut env: HashMap<OsString, OsString> = std::env::vars_os()
                .filter(|(k, _)| {
                    !k.eq_ignore_ascii_case("PATH")
                        && !k.eq_ignore_ascii_case("NoDefaultCurrentDirectoryInExePath")
                })
                .collect();
            env.insert("PATH".into(), bin.into_os_string());
            Fixture { base, cwd, env }
        }

        impl Fixture {
            fn run(&self, program: &Path, args: &[&str]) -> String {
                let args: Vec<OsString> = args.iter().map(OsString::from).collect();
                let res = run_external(
                    program,
                    &args,
                    &self.cwd,
                    &self.env,
                    None::<std::io::Empty>,
                    None,
                    &AtomicBool::new(false),
                    None,
                )
                .unwrap();
                String::from_utf8_lossy(&[res.stdout, res.stderr].concat())
                    .trim()
                    .to_string()
            }
        }

        const CMD: &str = r"C:\Windows\System32\cmd.exe";

        #[test]
        fn cmd_finds_programs_on_path_first_and_project_scripts_still_run() {
            let f = fixture("run");
            for (args, want) in [
                (vec!["/d", "/c", "tool"], "TOOL-PATH"),
                (vec!["/d", "/c", "tool & echo x"], "TOOL-PATH\r\nx"),
                (vec!["/d", "/s", "/c", "echo x & call tool"], "x \r\nTOOL-PATH"),
                (vec!["/d", "/c", "shim"], "TOOL-PATH"),
                (vec!["/d", "/c", "build.bat", "1"], "BUILD 1"),
                (vec!["/d", "/c", "build", "1"], "BUILD 1"),
                (vec!["/d", "/c", r".\build.bat 1"], "BUILD 1"),
                (vec!["/d", "/c", "echo x& call build.bat 1"], "x\r\nBUILD 1"),
                (vec!["/d", "/c", "cmd", "/d", "/c", "build.bat", "1"], "BUILD 1"),
                (vec!["/d", "/c", "cmd", "/d", "/c", "tool"], "TOOL-PATH"),
                (vec!["/d", "/c", "tool & build.bat"], "TOOL-PATH\r\n'build.bat' is not recognized as an internal or external command,\r\noperable program or batch file."),
                (vec!["/d", "/c", "if exist build.bat build 1"], "BUILD 1"),
                (vec!["/d", "/c", "cd sub dir&& inner"], "INNER"),
            ] {
                assert_eq!(f.run(Path::new(CMD), &args), want, "{args:?}");
            }
            // A wrapper on PATH started without a typed `cmd`, and a batch file of the project.
            assert_eq!(f.run(&f.base.join(r"bin\shim.cmd"), &[]), "TOOL-PATH");
            std::fs::write(f.cwd.join("uses.bat"), "@call build.bat 2\r\n").unwrap();
            assert_eq!(f.run(&f.cwd.join("uses.bat"), &[]), "BUILD 2");
            std::fs::remove_dir_all(&f.base).unwrap();
        }

        #[test]
        fn a_whole_cmd_script_follows_the_same_rule() {
            let mut f = fixture("script");
            let outer = format!("{CMD} /d /v:off /s /c !{SCRIPT_VAR}!");
            let file = std::env::temp_dir()
                .join(format!("fastsh-script-cmdlook_{}.cmd", std::process::id()));
            std::fs::write(&file, "@echo off\r\necho x\r\nbuild.bat 1\r\n").unwrap();
            for (text, want) in [
                ("tool & echo x".to_string(), "TOOL-PATH\r\nx"),
                ("build.bat 1".to_string(), "BUILD 1"),
                (r#"cd "sub dir" && inner.bat"#.to_string(), "INNER"),
                (format!("\"{}\"", file.display()), "x\r\nBUILD 1"),
            ] {
                f.env
                    .insert(SCRIPT_VAR.into(), format!("\"{text}\"").into());
                let out = f.run(Path::new(CMD), &["/d", "/v:on", "/s", "/c", &outer]);
                assert_eq!(out, want, "{text}");
            }
            std::fs::remove_file(file).unwrap();
            std::fs::remove_dir_all(&f.base).unwrap();
        }

        #[test]
        fn the_choice_of_the_caller_is_kept() {
            let mut f = fixture("caller");
            f.env
                .insert("nodefaultcurrentdirectoryinexepath".into(), "0".into());
            let vars = f.run(Path::new(CMD), &["/d", "/c", "set NoDefaultCurrent"]);
            assert_eq!(vars, "nodefaultcurrentdirectoryinexepath=0");
            std::fs::remove_dir_all(&f.base).unwrap();
        }
    }
}

fn is_safe_shim_rel_target(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.contains(['%', '\0', '\r', '\n', '"', '|', '&', '>', '<', ';'])
        && !rel.starts_with(['\\', '/'])
        && !(rel.len() >= 2 && rel.as_bytes()[1] == b':')
}

/// Inspects a Windows `.cmd` file (<= 16 KiB) and returns `(node_exe, prefix_args, js_target)`
/// ONLY when the entire file matches a verified standard Node `cmd-shim` or `npm-shim.js` wrapper.
/// Legacy `npm-prefix.js` wrappers, modified scripts, and arbitrary `.cmd`/`.bat` files return `None`
/// and fall back safely to `cmd.exe /d /s /c`.
fn parse_shim_node_invoke(line: &str, allowed_progs: &[&str]) -> Option<String> {
    let before_args = line.trim().strip_suffix("%*")?.trim_end();
    let mut rest_opt = None;
    for prog in allowed_progs {
        if before_args.len() > prog.len()
            && before_args[..prog.len()].eq_ignore_ascii_case(prog)
            && before_args.as_bytes()[prog.len()].is_ascii_whitespace()
        {
            rest_opt = Some(before_args[prog.len()..].trim());
            break;
        }
    }
    let rest = rest_opt?;
    let quoted = rest.strip_prefix('"')?.strip_suffix('"')?;
    let rel = quoted
        .strip_prefix("%dp0%\\")
        .or_else(|| quoted.strip_prefix("%~dp0\\"))
        .or_else(|| quoted.strip_prefix("%DP0%\\"))
        .or_else(|| quoted.strip_prefix("%~DP0\\"))
        .or_else(|| quoted.strip_prefix("%dp0%/"))
        .or_else(|| quoted.strip_prefix("%~dp0/"))
        .or_else(|| quoted.strip_prefix("%DP0%/"))
        .or_else(|| quoted.strip_prefix("%~DP0/"))?;
    if !is_safe_shim_rel_target(rel) {
        return None;
    }
    Some(rel.to_string())
}

fn strip_cmd_shim_title_prefix(line: &str) -> Option<&str> {
    let lower = line.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("endlocal & goto #_undefined_# 2>nul || title %comspec%")
    {
        let prefix_len = line.len() - rest.len();
        let after = line[prefix_len..].trim_start();
        let after_amp = after.strip_prefix('&')?.trim_start();
        return Some(after_amp);
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShimNodeSource {
    SiblingOnly,
    SiblingOrPath,
    PathOnly,
}

fn match_modern_cmd_shim(
    lines: &[&str],
    upper: &[String],
) -> Option<(String, Option<String>, ShimNodeSource)> {
    let mut i = 0usize;
    let expect = |idx: &mut usize, choices: &[&str]| -> bool {
        if *idx < upper.len() && choices.contains(&upper[*idx].as_str()) {
            *idx += 1;
            true
        } else {
            false
        }
    };
    if !expect(&mut i, &["GOTO START"]) {
        return None;
    }
    if !expect(&mut i, &[":FIND_DP0"]) {
        return None;
    }
    if !expect(&mut i, &["SET DP0=%~DP0"]) {
        return None;
    }
    if !expect(&mut i, &["EXIT /B"]) {
        return None;
    }
    if !expect(&mut i, &[":START"]) {
        return None;
    }
    if !expect(&mut i, &["SETLOCAL", "@SETLOCAL"]) {
        return None;
    }
    if !expect(&mut i, &["CALL :FIND_DP0"]) {
        return None;
    }
    if !expect(
        &mut i,
        &[
            "IF EXIST \"%DP0%\\NODE.EXE\" (",
            "IF EXIST \"%~DP0\\NODE.EXE\" (",
        ],
    ) {
        return None;
    }
    if !expect(
        &mut i,
        &[
            "SET \"_PROG=%DP0%\\NODE.EXE\"",
            "SET \"_PROG=%~DP0\\NODE.EXE\"",
        ],
    ) {
        return None;
    }
    if !expect(&mut i, &[") ELSE ("]) {
        return None;
    }
    if !expect(&mut i, &["SET \"_PROG=NODE\"", "SET _PROG=NODE"]) {
        return None;
    }
    let _ = expect(
        &mut i,
        &[
            "SET PATHEXT=%PATHEXT:;.JS;=;%",
            "@SET PATHEXT=%PATHEXT:;.JS;=;%",
        ],
    );
    if !expect(&mut i, &[")"]) {
        return None;
    }
    if i + 1 != lines.len() {
        return None;
    }
    let inv_raw = lines[i];
    let inv = strip_cmd_shim_title_prefix(inv_raw).unwrap_or(inv_raw);
    let rel = parse_shim_node_invoke(inv, &["\"%_prog%\""])?;
    Some((rel, None, ShimNodeSource::SiblingOrPath))
}

fn match_legacy_if_exist_cmd_shim(
    lines: &[&str],
    upper: &[String],
) -> Option<(String, Option<String>, ShimNodeSource)> {
    let mut i = 0usize;
    let expect = |idx: &mut usize, choices: &[&str]| -> bool {
        if *idx < upper.len() && choices.contains(&upper[*idx].as_str()) {
            *idx += 1;
            true
        } else {
            false
        }
    };
    if !expect(
        &mut i,
        &[
            "@IF EXIST \"%~DP0\\NODE.EXE\" (",
            "IF EXIST \"%~DP0\\NODE.EXE\" (",
        ],
    ) {
        return None;
    }
    if i >= lines.len() {
        return None;
    }
    let rel1 = parse_shim_node_invoke(lines[i], &["\"%~dp0\\node.exe\""])?;
    i += 1;
    if !expect(&mut i, &[") ELSE ("]) {
        return None;
    }
    let _ = expect(&mut i, &["@SETLOCAL", "SETLOCAL"]);
    let _ = expect(
        &mut i,
        &[
            "@SET PATHEXT=%PATHEXT:;.JS;=;%",
            "SET PATHEXT=%PATHEXT:;.JS;=;%",
        ],
    );
    if i >= lines.len() {
        return None;
    }
    let rel2 = parse_shim_node_invoke(lines[i], &["node", "node.exe"])?;
    if !rel1.eq_ignore_ascii_case(&rel2) {
        return None;
    }
    i += 1;
    if !expect(&mut i, &[")"]) {
        return None;
    }
    if i != lines.len() {
        return None;
    }
    Some((rel1, None, ShimNodeSource::SiblingOrPath))
}

fn match_npm_shim_template(
    lines: &[&str],
    upper: &[String],
) -> Option<(String, Option<String>, ShimNodeSource)> {
    let mut i = 0usize;
    let expect = |idx: &mut usize, choices: &[&str]| -> bool {
        if *idx < upper.len() && choices.contains(&upper[*idx].as_str()) {
            *idx += 1;
            true
        } else {
            false
        }
    };
    let _ = expect(&mut i, &["SETLOCAL", "@SETLOCAL"]);
    if !expect(
        &mut i,
        &[
            "SET \"NODE_EXE=%~DP0\\NODE.EXE\"",
            "SET \"NODE_EXE=%DP0%\\NODE.EXE\"",
        ],
    ) {
        return None;
    }
    if !expect(&mut i, &["IF NOT EXIST \"%NODE_EXE%\" ("]) {
        return None;
    }
    if !expect(&mut i, &["SET \"NODE_EXE=NODE\""]) {
        return None;
    }
    if !expect(&mut i, &[")"]) {
        return None;
    }
    if i >= lines.len() {
        return None;
    }
    let shim_line = lines[i];
    let rest = shim_line
        .strip_prefix("SET \"NPM_SHIM_JS=%~dp0\\")
        .or_else(|| shim_line.strip_prefix("set \"NPM_SHIM_JS=%~dp0\\"))?;
    let shim_rel = rest.strip_suffix('"')?;
    if !is_safe_shim_rel_target(shim_rel) {
        return None;
    }
    i += 1;
    if i >= lines.len() {
        return None;
    }
    let before_args = lines[i].trim().strip_suffix("%*")?.trim_end();
    let inv_rest = before_args
        .strip_prefix("\"%NODE_EXE%\" \"%NPM_SHIM_JS%\"")
        .or_else(|| before_args.strip_prefix("\"%NODE_EXE%\"  \"%NPM_SHIM_JS%\""))?;
    let sub = inv_rest.trim();
    if sub != "npm" && sub != "npx" {
        return None;
    }
    i += 1;
    let _ = expect(&mut i, &["ENDLOCAL"]);
    if i != lines.len() {
        return None;
    }
    Some((shim_rel.to_string(), Some(sub.to_string()), ShimNodeSource::SiblingOrPath))
}

fn match_minimal_node_wrapper(
    lines: &[&str],
    upper: &[String],
) -> Option<(String, Option<String>, ShimNodeSource)> {
    let mut i = 0usize;
    let expect = |idx: &mut usize, choices: &[&str]| -> bool {
        if *idx < upper.len() && choices.contains(&upper[*idx].as_str()) {
            *idx += 1;
            true
        } else {
            false
        }
    };
    let _ = expect(&mut i, &["SETLOCAL", "@SETLOCAL"]);
    let mut defined_prog: Option<&'static str> = None;
    if expect(&mut i, &["IF EXIST \"%~DP0\\NODE.EXE\" ("]) {
        if expect(&mut i, &["SET \"_PROG=%~DP0\\NODE.EXE\""]) {
            if !expect(&mut i, &[") ELSE ("]) {
                return None;
            }
            if !expect(&mut i, &["SET \"_PROG=NODE\"", "SET _PROG=NODE"]) {
                return None;
            }
            let _ = expect(
                &mut i,
                &[
                    "SET PATHEXT=%PATHEXT:;.JS;=;%",
                    "@SET PATHEXT=%PATHEXT:;.JS;=;%",
                ],
            );
            if !expect(&mut i, &[")"]) {
                return None;
            }
            defined_prog = Some("\"%_prog%\"");
        } else if expect(&mut i, &["SET \"NODE_EXE=%~DP0\\NODE.EXE\""]) {
            if !expect(&mut i, &[") ELSE ("]) {
                return None;
            }
            if !expect(&mut i, &["SET \"NODE_EXE=NODE\""]) {
                return None;
            }
            if !expect(&mut i, &[")"]) {
                return None;
            }
            defined_prog = Some("\"%NODE_EXE%\"");
        } else {
            return None;
        }
    } else if expect(&mut i, &["SET \"NODE_EXE=%~DP0\\NODE.EXE\""]) {
        if !expect(&mut i, &["IF NOT EXIST \"%NODE_EXE%\" ("]) {
            return None;
        }
        if !expect(&mut i, &["SET \"NODE_EXE=NODE\""]) {
            return None;
        }
        if !expect(&mut i, &[")"]) {
            return None;
        }
        defined_prog = Some("\"%NODE_EXE%\"");
    }
    if i >= lines.len() {
        return None;
    }
    let (rel, node_source) = match defined_prog {
        Some(p) => (
            parse_shim_node_invoke(lines[i], &[p])?,
            ShimNodeSource::SiblingOrPath,
        ),
        None => {
            if let Some(rel) = parse_shim_node_invoke(lines[i], &["\"%~dp0\\node.exe\""]) {
                (rel, ShimNodeSource::SiblingOnly)
            } else {
                let rel = parse_shim_node_invoke(lines[i], &["node", "node.exe"])?;
                (rel, ShimNodeSource::PathOnly)
            }
        }
    };
    i += 1;
    let _ = expect(&mut i, &["ENDLOCAL"]);
    if i != lines.len() {
        return None;
    }
    Some((rel, None, node_source))
}

fn try_match_node_cmd_shim(
    program: &Path,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Option<(PathBuf, Vec<OsString>)> {
    let meta = std::fs::metadata(program).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > 16 * 1024 {
        return None;
    }
    let bytes = std::fs::read(program).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let full_upper = text.to_ascii_uppercase();
    // Never bypass legacy npm/npx prefix-probing scripts or dynamic/complex batch logic.
    if full_upper.contains("NPM_PREFIX_JS")
        || full_upper.contains("NPM-PREFIX.JS")
        || full_upper.contains("FOR /")
        || full_upper.contains("POWERSHELL")
        || full_upper.contains("PWSH")
        || full_upper.contains("SETX ")
    {
        return None;
    }

    let shim_dir = program.parent()?;
    let mut lines: Vec<&str> = Vec::new();
    let mut upper: Vec<String> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("::") {
            continue;
        }
        let u = line.to_ascii_uppercase();
        if u.starts_with("REM ") || u == "REM" {
            continue;
        }
        lines.push(line);
        upper.push(u);
    }
    if lines.is_empty() {
        return None;
    }
    // Allow at most one leading `@ECHO OFF` / `ECHO OFF` at index 0.
    let start = if matches!(upper[0].as_str(), "@ECHO OFF" | "ECHO OFF") {
        1
    } else {
        0
    };
    let body_lines = &lines[start..];
    let body_upper = &upper[start..];
    if body_lines.is_empty() {
        return None;
    }

    let (rel_target, extra_trailing_arg, node_source) = match_modern_cmd_shim(body_lines, body_upper)
        .or_else(|| match_legacy_if_exist_cmd_shim(body_lines, body_upper))
        .or_else(|| match_npm_shim_template(body_lines, body_upper))
        .or_else(|| match_minimal_node_wrapper(body_lines, body_upper))?;

    let target_path = shim_dir.join(rel_target.replace('/', "\\"));
    if !target_path.is_file() {
        return None;
    }

    // Preserve the wrapper's exact runtime selection:
    // - SiblingOnly (`"%~dp0\node.exe"` without IF EXIST fallback): require sibling node.exe,
    //   falling back to native cmd.exe if missing so exit status/error matches cmd.exe.
    // - SiblingOrPath (`IF EXIST ... ELSE node`): prefer sibling node.exe, else resolve PATH `node`.
    // - PathOnly (bare `node` / `node.exe`): resolve via cwd/PATH matching cmd.exe.
    let resolve_path_node = || -> Option<PathBuf> {
        let resolved = resolve_executable(OsStr::new("node"), cwd, env).ok()?;
        let ext = resolved
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if ext != "exe" {
            return None;
        }
        Some(resolved)
    };
    let sibling_node = shim_dir.join("node.exe");
    let node_exe = match node_source {
        ShimNodeSource::SiblingOnly => {
            if sibling_node.is_file() {
                sibling_node
            } else {
                return None;
            }
        }
        ShimNodeSource::SiblingOrPath => {
            if sibling_node.is_file() {
                sibling_node
            } else {
                resolve_path_node()?
            }
        }
        ShimNodeSource::PathOnly => resolve_path_node()?,
    };

    let mut prefix_args = vec![target_path.into_os_string()];
    if let Some(sub) = extra_trailing_arg {
        prefix_args.push(OsString::from(sub));
    }
    Some((node_exe, prefix_args))
}

fn resolve_direct_launch(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<(PathBuf, Vec<u16>), String> {
    let ext = program
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if ext == "cmd" {
        if let Some((node_exe, mut prefix_args)) = try_match_node_cmd_shim(program, cwd, env) {
            prefix_args.extend(args.iter().cloned());
            return Ok((
                node_exe.clone(),
                build_command_line(&node_exe, &prefix_args, cwd)?,
            ));
        }
    }
    if ext == "cmd" || ext == "bat" {
        let comspec = resolve_comspec(env);
        let cmdline = build_cmd_batch_command_line(&comspec, program, args)?;
        Ok((comspec, cmdline))
    } else {
        Ok((
            program.to_path_buf(),
            build_command_line(program, args, cwd)?,
        ))
    }
}

fn build_cmd_raw_launch(
    command: &str,
    env: &HashMap<OsString, OsString>,
) -> Result<(PathBuf, Vec<u16>), String> {
    if command.contains(['\0', '\r', '\n']) {
        return Err("raw cmd command contains unsupported control newline/NUL".to_string());
    }
    let comspec = resolve_comspec(env);
    if has_embedded_nul(comspec.as_os_str())
        || comspec.to_string_lossy().contains(['"', '\r', '\n'])
    {
        return Err("comspec path contains invalid characters".to_string());
    }
    let mut cmdline = String::new();
    append_quoted_arg(&mut cmdline, comspec.as_os_str());
    cmdline.push_str(" /d /s /c \"");
    cmdline.push_str(command);
    cmdline.push('"');
    let utf16_chars = cmdline.encode_utf16().count();
    if utf16_chars > MAX_CMD_EXE_CHARS {
        return Err(format!(
            "raw cmd command exceeds cmd.exe 8,191-char limit ({utf16_chars} chars)"
        ));
    }
    let cmdline_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
    if cmdline_w.len() > MAX_WIN32_CMDLINE_UTF16 {
        return Err(format!(
            "raw cmd command exceeds Win32 32,767 UTF-16 limit ({} units)",
            cmdline_w.len()
        ));
    }
    Ok((comspec, cmdline_w))
}

/// Spawns an isolated Win32 process with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`
/// and a dedicated `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object.
#[allow(dead_code)]
pub fn spawn_isolated(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<SpawnedProcess, String> {
    let (actual_prog, cmdline_w) = resolve_direct_launch(program, args, cwd, env)?;
    spawn_win32_process(&actual_prog, cmdline_w, cwd, env)
}

/// Spawns `cmd.exe /d /s /c "<raw_command>"` inside an isolated Job Object.
#[allow(dead_code)]
pub fn spawn_cmd_raw(
    command: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<SpawnedProcess, String> {
    let (comspec, cmdline_w) = build_cmd_raw_launch(command, env)?;
    spawn_win32_process(&comspec, cmdline_w, cwd, env)
}

struct ChildStdioHandles {
    stdin_read: OwnedHandle,
    stdout_write: OwnedHandle,
    stderr_write: OwnedHandle,
}

fn spawn_into_job_with_stdio(
    actual_prog: &Path,
    mut cmdline_w: Vec<u16>,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    job: &OwnedHandle,
    stdio: ChildStdioHandles,
) -> Result<(OwnedHandle, u32), String> {
    let ChildStdioHandles {
        stdin_read,
        stdout_write,
        stderr_write,
    } = stdio;
    set_inheritable(&stdin_read)?;
    set_inheritable(&stdout_write)?;
    set_inheritable(&stderr_write)?;

    let inherit_list = [stdin_read.raw(), stdout_write.raw(), stderr_write.raw()];
    let mut attr_list = AttrListBuf::new_with_handle_list(&inherit_list)?;

    let is_python = actual_prog
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| {
            let low = s.to_ascii_lowercase();
            low == "python" || low == "python3" || low == "pythonw" || low == "py"
        })
        .unwrap_or(false);
    let eff_env: Cow<'_, HashMap<OsString, OsString>> = if is_python {
        let has_utf8 = env
            .keys()
            .any(|k| k.to_string_lossy().eq_ignore_ascii_case("PYTHONUTF8"));
        let has_io = env
            .keys()
            .any(|k| k.to_string_lossy().eq_ignore_ascii_case("PYTHONIOENCODING"));
        let has_unbuf = env
            .keys()
            .any(|k| k.to_string_lossy().eq_ignore_ascii_case("PYTHONUNBUFFERED"));
        if has_utf8 && has_io && has_unbuf {
            Cow::Borrowed(env)
        } else {
            let mut cloned = env.clone();
            if !has_utf8 {
                cloned.insert(OsString::from("PYTHONUTF8"), OsString::from("1"));
            }
            if !has_io {
                cloned.insert(OsString::from("PYTHONIOENCODING"), OsString::from("utf-8"));
            }
            if !has_unbuf {
                cloned.insert(OsString::from("PYTHONUNBUFFERED"), OsString::from("1"));
            }
            Cow::Owned(cloned)
        }
    } else if is_cmd_exe(actual_prog)
        && !has_no_default_cwd_in_exe_path(env)
        && cmd_lookup::path_only(&cmdline_w, cwd, env)
    {
        let mut cloned = env.clone();
        cloned.insert(
            OsString::from("NoDefaultCurrentDirectoryInExePath"),
            OsString::from("1"),
        );
        Cow::Owned(cloned)
    } else {
        Cow::Borrowed(env)
    };

    let app_w = to_wide_null(actual_prog.as_os_str());
    let cwd_w = to_wide_null(cwd.as_os_str());
    let env_w = build_env_block_cached(eff_env.as_ref());

    let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si_ex.StartupInfo.hStdInput = stdin_read.raw();
    si_ex.StartupInfo.hStdOutput = stdout_write.raw();
    si_ex.StartupInfo.hStdError = stderr_write.raw();
    si_ex.lpAttributeList = attr_list.as_mut_ptr();

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessW(
            app_w.as_ptr(),
            cmdline_w.as_mut_ptr(),
            null(),
            null(),
            1, // bInheritHandles = TRUE (restricted to inherit_list via PROC_THREAD_ATTRIBUTE_HANDLE_LIST)
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT,
            env_w.as_ptr() as *const c_void,
            cwd_w.as_ptr(),
            (&raw const si_ex) as *const STARTUPINFOW,
            &mut pi,
        )
    };
    let create_err = if ok == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };

    // Immediately drop parent copies of child pipe ends regardless of CreateProcessW outcome.
    drop(stdin_read);
    drop(stdout_write);
    drop(stderr_write);

    if ok == 0 {
        return Err(format!(
            "CreateProcessW('{}') failed: OS error {create_err}",
            actual_prog.display(),
        ));
    }

    let process = OwnedHandle(pi.hProcess);
    let thread_h = OwnedHandle(pi.hThread);
    let pid = pi.dwProcessId;

    if unsafe { AssignProcessToJobObject(job.raw(), process.raw()) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            TerminateProcess(process.raw(), 1);
        }
        return Err(format!("AssignProcessToJobObject failed: OS error {err}"));
    }

    if unsafe { ResumeThread(thread_h.raw()) } == u32::MAX {
        let err = unsafe { GetLastError() };
        unsafe {
            TerminateProcess(process.raw(), 1);
        }
        return Err(format!("ResumeThread failed: OS error {err}"));
    }
    drop(thread_h);

    Ok((process, pid))
}

fn create_kill_on_close_job() -> Result<OwnedHandle, String> {
    let job_raw = unsafe { CreateJobObjectW(null(), null()) };
    if job_raw.is_null() {
        return Err(format!("CreateJobObjectW failed: OS error {}", unsafe {
            GetLastError()
        }));
    }
    let job = OwnedHandle(job_raw);

    let mut limit_info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limit_info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            (&raw const limit_info) as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(format!("SetInformationJobObject failed: OS error {}", unsafe {
            GetLastError()
        }));
    }
    Ok(job)
}

#[allow(dead_code)]
fn spawn_win32_process(
    actual_prog: &Path,
    cmdline_w: Vec<u16>,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<SpawnedProcess, String> {
    let (stdin_read, stdin_write) = create_pipe_pair()?;
    let (stdout_read, stdout_write) = create_pipe_pair()?;
    let (stderr_read, stderr_write) = create_pipe_pair()?;
    let job = create_kill_on_close_job()?;
    let (process, pid) = spawn_into_job_with_stdio(
        actual_prog,
        cmdline_w,
        cwd,
        env,
        &job,
        ChildStdioHandles {
            stdin_read,
            stdout_write,
            stderr_write,
        },
    )?;

    Ok(SpawnedProcess {
        job,
        process,
        pid,
        stdin_write: Some(stdin_write),
        stdout_read: Some(stdout_read),
        stderr_read: Some(stderr_read),
    })
}

pub(crate) type StreamChunkCb = Box<dyn FnMut(&[u8]) + Send>;

/// Sink for IOCP pipe reads (`run_external` uses `Capped`, `session.rs` uses `Stream`).
pub(crate) enum PipeSink {
    Capped {
        buf: Vec<u8>,
        max_bytes: usize,
        dropped_bytes: u64,
        skip_utf8_trim: bool,
        tap: Option<(OutputTap, Stream)>,
    },
    Stream(StreamChunkCb),
}

impl PipeSink {
    pub(crate) fn capped(max_bytes: usize) -> Self {
        Self::tapped(max_bytes, None)
    }

    fn tapped(max_bytes: usize, tap: Option<(OutputTap, Stream)>) -> Self {
        Self::Capped {
            buf: Vec::new(),
            max_bytes,
            dropped_bytes: 0,
            skip_utf8_trim: false,
            tap,
        }
    }

    pub(crate) fn stream<F: FnMut(&[u8]) + Send + 'static>(f: F) -> Self {
        Self::Stream(Box::new(f))
    }

    fn push(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        match self {
            Self::Capped {
                buf,
                max_bytes,
                dropped_bytes,
                skip_utf8_trim,
                tap,
            } => {
                if let Some((tap, stream)) = tap {
                    tap.send(*stream, chunk);
                }
                let take = chunk.len().min(*max_bytes - buf.len());
                buf.extend_from_slice(&chunk[..take]);
                *dropped_bytes += (chunk.len() - take) as u64;
                // Preserve possible binary stdout for decode_vec_smart_preserving_binary.
                if !*skip_utf8_trim && memchr::memchr(0, chunk).is_some() {
                    *skip_utf8_trim = true;
                }
            }
            Self::Stream(cb) => cb(chunk),
        }
    }

    pub(crate) fn take_bytes(&mut self) -> Vec<u8> {
        match self {
            Self::Capped {
                buf,
                dropped_bytes,
                skip_utf8_trim,
                ..
            } => {
                let mut out = std::mem::take(buf);
                if *dropped_bytes != 0 && !*skip_utf8_trim {
                    let before = out.len();
                    trim_truncated_utf8_tail(&mut out);
                    *dropped_bytes += (before - out.len()) as u64;
                }
                out
            }
            Self::Stream(_) => Vec::new(),
        }
    }

    pub(crate) fn dropped_bytes(&self) -> u64 {
        match self {
            Self::Capped { dropped_bytes, .. } => *dropped_bytes,
            Self::Stream(_) => 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildMode {
    OneShot,
    Session,
}

#[derive(Default)]
pub(crate) struct ChildHooks<'a> {
    pub(crate) on_primary_exit: Option<&'a mut (dyn FnMut(i32) + Send)>,
    pub(crate) on_stdout_eof: Option<&'a mut (dyn FnMut() + Send)>,
    pub(crate) on_stderr_eof: Option<&'a mut (dyn FnMut() + Send)>,
}

impl ChildHooks<'_> {
    fn notify_primary_exit(&mut self, code: i32) {
        if let Some(cb) = self.on_primary_exit.as_mut() {
            cb(code);
        }
    }

    fn notify_pipe_eof(&mut self, is_stdout: bool) {
        if is_stdout {
            if let Some(cb) = self.on_stdout_eof.as_mut() {
                cb();
            }
        } else if let Some(cb) = self.on_stderr_eof.as_mut() {
            cb();
        }
    }
}

pub(crate) struct ChildOutcome {
    pub(crate) exit_code: i32,
    pub(crate) reaped_helpers: usize,
    pub(crate) timed_out: bool,
}

struct PipeReadSlot {
    handle: OwnedHandle,
    overlapped: Box<OVERLAPPED>,
    buf: Box<[u8; 16 * 1024]>,
    pending: bool,
    eof: bool,
}

// Safe because `overlapped` is heap-allocated and only accessed while owned by a single thread.
unsafe impl Send for PipeReadSlot {}

impl PipeReadSlot {
    fn new(handle: OwnedHandle) -> Self {
        Self {
            handle,
            overlapped: Box::new(unsafe { std::mem::zeroed() }),
            buf: Box::new([0u8; 16 * 1024]),
            pending: false,
            eof: false,
        }
    }

    fn issue_read(&mut self) -> bool {
        if self.eof || self.pending {
            return !self.eof;
        }
        unsafe {
            std::ptr::write_bytes(self.overlapped.as_mut() as *mut OVERLAPPED, 0, 1);
        }
        let mut bytes_read: u32 = 0;
        let ok = unsafe {
            ReadFile(
                self.handle.raw(),
                self.buf.as_mut_ptr(),
                self.buf.len() as u32,
                &mut bytes_read,
                self.overlapped.as_mut() as *mut OVERLAPPED,
            )
        };
        if ok != 0 {
            // Even when ReadFile completes synchronously, Windows still posts a completion packet
            // to the bound IOCP (since FILE_SKIP_COMPLETION_PORT_ON_SUCCESS is not set).
            self.pending = true;
            true
        } else {
            let err = unsafe { GetLastError() };
            if err == windows_sys::Win32::Foundation::ERROR_IO_PENDING {
                self.pending = true;
                true
            } else {
                self.eof = true;
                false
            }
        }
    }

    fn cancel_io(&mut self) {
        if self.pending && self.handle.is_valid() {
            unsafe {
                CancelIoEx(self.handle.raw(), self.overlapped.as_mut() as *mut OVERLAPPED);
            }
        }
    }
}

impl Drop for PipeReadSlot {
    fn drop(&mut self) {
        if self.pending && self.handle.is_valid() {
            unsafe {
                CancelIoEx(self.handle.raw(), self.overlapped.as_mut() as *mut OVERLAPPED);
                let mut transferred: u32 = 0;
                GetOverlappedResult(
                    self.handle.raw(),
                    self.overlapped.as_mut() as *const OVERLAPPED,
                    &mut transferred,
                    1,
                );
            }
            self.pending = false;
            self.eof = true;
        }
    }
}

struct AbortWaitCtx {
    iocp: HANDLE,
}

unsafe impl Send for AbortWaitCtx {}
unsafe impl Sync for AbortWaitCtx {}

unsafe extern "system" fn abort_wait_callback(ctx: *mut c_void, _timed_out: bool) {
    if !ctx.is_null() {
        let c = &*(ctx as *const AbortWaitCtx);
        if !c.iocp.is_null() && c.iocp != INVALID_HANDLE_VALUE {
            PostQueuedCompletionStatus(c.iocp, 0, IOCP_KEY_ABORT, null());
        }
    }
}

struct AbortWaitGuard {
    wait_handle: HANDLE,
    _ctx: Box<AbortWaitCtx>,
}

impl AbortWaitGuard {
    fn register(event: &OwnedHandle, iocp: &OwnedHandle) -> Option<Self> {
        if !event.is_valid() || !iocp.is_valid() {
            return None;
        }
        let ctx = Box::new(AbortWaitCtx { iocp: iocp.raw() });
        let ctx_ptr = (&*ctx) as *const AbortWaitCtx as *const c_void;
        let mut wait_handle: HANDLE = null_mut();
        let ok = unsafe {
            RegisterWaitForSingleObject(
                &mut wait_handle,
                event.raw(),
                Some(abort_wait_callback),
                ctx_ptr,
                INFINITE,
                WT_EXECUTEONLYONCE,
            )
        };
        if ok == 0 || wait_handle.is_null() {
            return None;
        }
        Some(Self {
            wait_handle,
            _ctx: ctx,
        })
    }
}

impl Drop for AbortWaitGuard {
    fn drop(&mut self) {
        if !self.wait_handle.is_null() {
            unsafe {
                // Wait for any in-flight threadpool callback before `_ctx` or `iocp` can be freed.
                UnregisterWaitEx(self.wait_handle, INVALID_HANDLE_VALUE);
            }
            self.wait_handle = null_mut();
        }
    }
}

/// Unified overlapped named-pipe + Job-IOCP child process driver used by `run_external` and `session.rs`.
pub(crate) struct ManagedChild {
    stdout_slot: Option<PipeReadSlot>,
    stderr_slot: Option<PipeReadSlot>,
    stdin_write: Option<OwnedHandle>,
    process: OwnedHandle,
    job: Arc<OwnedHandle>,
    iocp: OwnedHandle,
    pid: u32,
    /// Session mode only: end helpers left behind once the main process and both output pipes
    /// are done (a script step, whose next command is waiting) instead of staying alive with them.
    ends_helpers: bool,
    /// Holds back that ending so tests can observe the state in between.
    #[cfg(test)]
    helper_end_pause: Duration,
}

/// How often a session whose main process has exited re-reads the job's process count. Windows
/// does not guarantee delivery of job completion messages, so the count is the authority.
const JOB_COUNT_POLL: Duration = Duration::from_millis(200);
/// How long output pipes may stay open once every process of a command has ended. A program that
/// Windows started outside the job (a Store alias does that) can hold them open for as long as it
/// lives.
const LEFT_OPEN_GRACE: Duration = Duration::from_millis(150);
/// The same limit when that program never stops writing.
const LEFT_OPEN_LIMIT: Duration = Duration::from_secs(2);
/// How long a stopped command waits for its terminated processes to be gone.
const STOPPED_SESSION_REAP: Duration = Duration::from_secs(2);
const STOPPED_COMMAND_REAP: Duration = Duration::from_millis(250);

impl ManagedChild {
    pub(crate) fn spawn(
        program: &Path,
        args: &[OsString],
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
        mode: ChildMode,
    ) -> Result<Self, String> {
        let (actual_prog, cmdline_w) = resolve_direct_launch(program, args, cwd, env)?;
        Self::spawn_inner(&actual_prog, cmdline_w, cwd, env, mode, None)
    }

    pub(crate) fn spawn_with_stdin_file(
        program: &Path,
        args: &[OsString],
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
        stdin_file: Option<std::fs::File>,
    ) -> Result<Self, String> {
        let (actual_prog, cmdline_w) = resolve_direct_launch(program, args, cwd, env)?;
        // Without a file the caller feeds stdin with blocking writes, so the pipe must be the
        // plain one even when the child is later driven in session mode.
        let mut child = Self::spawn_inner(
            &actual_prog,
            cmdline_w,
            cwd,
            env,
            ChildMode::OneShot,
            stdin_file,
        )?;
        child.ends_helpers = true;
        #[cfg(test)]
        if let Some(ms) = env.get(OsStr::new("FASTSH_TEST_HELPER_END_PAUSE_MS")) {
            child.helper_end_pause =
                Duration::from_millis(ms.to_string_lossy().parse().expect("pause in ms"));
        }
        Ok(child)
    }

    #[allow(dead_code)]
    pub(crate) fn spawn_cmd_raw(
        command: &str,
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
    ) -> Result<Self, String> {
        let (comspec, cmdline_w) = build_cmd_raw_launch(command, env)?;
        Self::spawn_inner(&comspec, cmdline_w, cwd, env, ChildMode::Session, None)
    }

    fn spawn_inner(
        actual_prog: &Path,
        cmdline_w: Vec<u16>,
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
        mode: ChildMode,
        stdin_file: Option<std::fs::File>,
    ) -> Result<Self, String> {
        let iocp_raw = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) };
        if iocp_raw.is_null() {
            return Err(format!(
                "CreateIoCompletionPort failed: OS error {}",
                unsafe { GetLastError() }
            ));
        }
        let iocp = OwnedHandle(iocp_raw);

        let job = Arc::new(create_kill_on_close_job()?);
        let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: IOCP_KEY_JOB as *mut c_void,
            CompletionPort: iocp.raw(),
        };
        let assoc_ok = unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectAssociateCompletionPortInformation,
                (&raw const assoc) as *const c_void,
                std::mem::size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            )
        };
        if assoc_ok == 0 {
            return Err(format!(
                "SetInformationJobObject(AssociateCompletionPort) failed: OS error {}",
                unsafe { GetLastError() }
            ));
        }

        // Session writes use their own completion event. Only output pipes join the IOCP.
        let (stdin_read, stdin_write) = if let Some(file) = stdin_file {
            use std::os::windows::io::IntoRawHandle;
            (OwnedHandle(file.into_raw_handle() as HANDLE), None)
        } else {
            let (read, write) = match mode {
                ChildMode::OneShot => create_pipe_pair()?,
                ChildMode::Session => {
                    let (write, read, _) = create_overlapped_pipe_pair(PipeDirection::Outbound)?;
                    (read, write)
                }
            };
            (read, Some(write))
        };
        let (stdout_read, stdout_write, _) = create_overlapped_pipe_pair(PipeDirection::Inbound)?;
        let (stderr_read, stderr_write, _) = create_overlapped_pipe_pair(PipeDirection::Inbound)?;

        if unsafe { CreateIoCompletionPort(stdout_read.raw(), iocp.raw(), IOCP_KEY_STDOUT, 0) }
            .is_null()
        {
            return Err(format!(
                "CreateIoCompletionPort(stdout) failed: OS error {}",
                unsafe { GetLastError() }
            ));
        }
        if unsafe { CreateIoCompletionPort(stderr_read.raw(), iocp.raw(), IOCP_KEY_STDERR, 0) }
            .is_null()
        {
            return Err(format!(
                "CreateIoCompletionPort(stderr) failed: OS error {}",
                unsafe { GetLastError() }
            ));
        }

        let (process, pid) = spawn_into_job_with_stdio(
            actual_prog,
            cmdline_w,
            cwd,
            env,
            &job,
            ChildStdioHandles {
                stdin_read,
                stdout_write,
                stderr_write,
            },
        )?;

        Ok(Self {
            stdout_slot: Some(PipeReadSlot::new(stdout_read)),
            stderr_slot: Some(PipeReadSlot::new(stderr_read)),
            stdin_write,
            process,
            job,
            iocp,
            pid,
            ends_helpers: false,
            #[cfg(test)]
            helper_end_pause: Duration::ZERO,
        })
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn job(&self) -> &Arc<OwnedHandle> {
        &self.job
    }

    pub(crate) fn take_stdin_write(&mut self) -> Option<OwnedHandle> {
        self.stdin_write.take()
    }

    pub(crate) fn drive(
        &mut self,
        mode: ChildMode,
        stdout_sink: &mut PipeSink,
        stderr_sink: &mut PipeSink,
        deadline: Option<Instant>,
        abort: (&AtomicBool, Option<&OwnedHandle>),
        mut hooks: ChildHooks<'_>,
    ) -> ChildOutcome {
        let (abort_flag, abort_event) = abort;
        let mut stdout_slot = self.stdout_slot.take().expect("stdout_slot");
        let mut stderr_slot = self.stderr_slot.take().expect("stderr_slot");

        if abort_flag.load(Ordering::Acquire) || deadline.is_some_and(|dl| Instant::now() >= dl) {
            unsafe {
                TerminateJobObject(self.job.raw(), 124);
                TerminateProcess(self.process.raw(), 124);
            }
            drop(stdout_slot);
            drop(stderr_slot);
            return ChildOutcome {
                exit_code: 124,
                reaped_helpers: 0,
                timed_out: true,
            };
        }

        let _abort_guard = abort_event.and_then(|ev| AbortWaitGuard::register(ev, &self.iocp));

        if !stdout_slot.issue_read() {
            hooks.notify_pipe_eof(true);
        }
        if !stderr_slot.issue_read() {
            hooks.notify_pipe_eof(false);
        }

        let mut primary_exited = false;
        let mut primary_exit_code: Option<i32> = None;
        let mut job_zero = false;
        let mut helper_pids: HashSet<u32> = HashSet::new();
        let mut reaped_helpers = 0usize;
        let mut reaped_done = false;
        let mut timed_out = false;
        let mut reap_deadline: Option<Instant> = None;
        let mut zero_fallback_deadline: Option<Instant> = None;
        let mut job_zero_at: Option<Instant> = None;
        let mut left_open = false;
        // Session mode: handles of every helper seen, so completion can wait for the processes
        // themselves (a job reports zero shortly before the last process object is signalled).
        let mut helper_handles: Vec<OwnedHandle> = Vec::new();
        let mut helper_end_at: Option<Instant> = None;
        let mut job_poll_at: Option<Instant> = None;

        loop {
            let pipes_done = stdout_slot.eof && stderr_slot.eof;
            if mode == ChildMode::Session && primary_exited && !job_zero {
                let now = Instant::now();
                if job_poll_at.is_none_or(|at| now >= at) {
                    job_zero = active_process_count(&self.job) == Some(0);
                    job_poll_at = Some(now + JOB_COUNT_POLL);
                }
                if self.ends_helpers && pipes_done && !job_zero && !reaped_done {
                    #[cfg(test)]
                    let pause = self.helper_end_pause;
                    #[cfg(not(test))]
                    let pause = Duration::ZERO;
                    if now >= *helper_end_at.get_or_insert(now + pause) {
                        reaped_helpers = count_non_console_helpers(&helper_pids);
                        reaped_done = true;
                        helper_end_at = None;
                        unsafe {
                            TerminateJobObject(self.job.raw(), 1);
                        }
                    }
                }
            }
            if pipes_done && job_zero {
                break;
            }

            if abort_flag.load(Ordering::Acquire)
                || deadline.is_some_and(|dl| Instant::now() >= dl)
            {
                timed_out = true;
                break;
            }

            if mode == ChildMode::OneShot && primary_exited && !job_zero && !reaped_done {
                if !helper_pids.is_empty() {
                    let should_reap = pipes_done
                        || reap_deadline.is_some_and(|rdl| Instant::now() >= rdl);
                    if should_reap {
                        reaped_helpers = count_non_console_helpers(&helper_pids);
                        reaped_done = true;
                        reap_deadline = None;
                        unsafe {
                            TerminateJobObject(self.job.raw(), 1);
                        }
                    } else if reap_deadline.is_none() {
                        reap_deadline = Some(Instant::now() + Duration::from_millis(10));
                    }
                } else if zero_fallback_deadline.is_some_and(|zdl| Instant::now() >= zdl) {
                    reaped_done = true;
                    zero_fallback_deadline = None;
                    unsafe {
                        TerminateJobObject(self.job.raw(), 1);
                    }
                } else if zero_fallback_deadline.is_none() {
                    zero_fallback_deadline = Some(Instant::now() + Duration::from_millis(50));
                }
            }

            let next_dl = [
                deadline,
                reap_deadline,
                zero_fallback_deadline,
                helper_end_at,
                job_poll_at.filter(|_| !job_zero),
            ]
                .into_iter()
                .flatten()
                .min();
            let wait_ms = match next_dl {
                Some(dl) => compute_wait_ms(Some(dl), Instant::now()),
                None if _abort_guard.is_some() => INFINITE,
                None => 50,
            };
            // Nobody the command started is left to write. What the pipes already hold is still
            // read, so this ends only when a wait finds nothing.
            let grace_ends = (job_zero && (mode == ChildMode::OneShot || self.ends_helpers))
                .then(|| *job_zero_at.get_or_insert_with(Instant::now) + LEFT_OPEN_GRACE);
            let wait_ms = match grace_ends {
                Some(at) => wait_ms.min(compute_wait_ms(Some(at), Instant::now())),
                None => wait_ms,
            };
            if job_zero_at.is_some_and(|at| at.elapsed() >= LEFT_OPEN_LIMIT) {
                left_open = true;
                break;
            }

            let mut bytes_transferred: u32 = 0;
            let mut completion_key: usize = 0;
            let mut lp_overlapped: *mut OVERLAPPED = null_mut();
            let ok = unsafe {
                GetQueuedCompletionStatus(
                    self.iocp.raw(),
                    &mut bytes_transferred,
                    &mut completion_key,
                    &mut lp_overlapped,
                    wait_ms,
                )
            };

            if ok == 0 && lp_overlapped.is_null() {
                let err = unsafe { GetLastError() };
                if err == WAIT_TIMEOUT_WIN32 {
                    if grace_ends.is_some_and(|at| Instant::now() >= at) {
                        left_open = true;
                        break;
                    }
                    continue;
                }
                break;
            }

            match completion_key {
                IOCP_KEY_ABORT => {
                    timed_out = true;
                    break;
                }
                IOCP_KEY_JOB => {
                    let msg = bytes_transferred;
                    let msg_pid = (lp_overlapped as usize) as u32;
                    match msg {
                        JOB_OBJECT_MSG_NEW_PROCESS => {
                            if msg_pid != 0 && msg_pid != self.pid {
                                helper_pids.insert(msg_pid);
                                if mode == ChildMode::Session {
                                    // Handles of helpers that are already gone are not needed.
                                    helper_handles.retain(|h| !is_signalled(h));
                                    helper_handles.extend(open_job_member(msg_pid, &self.job));
                                }
                            }
                        }
                        JOB_OBJECT_MSG_EXIT_PROCESS | JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS => {
                            if msg_pid == self.pid {
                                if !primary_exited {
                                    primary_exited = true;
                                    let code = read_primary_exit_code(&self.process);
                                    primary_exit_code = Some(code);
                                    hooks.notify_primary_exit(code);
                                }
                            } else {
                                helper_pids.remove(&msg_pid);
                            }
                        }
                        JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => {
                            job_zero = true;
                            helper_pids.clear();
                            reap_deadline = None;
                            zero_fallback_deadline = None;
                            if !primary_exited {
                                primary_exited = true;
                                let code = read_primary_exit_code(&self.process);
                                primary_exit_code = Some(code);
                                hooks.notify_primary_exit(code);
                            }
                        }
                        _ => {}
                    }
                }
                IOCP_KEY_STDOUT | IOCP_KEY_STDERR => {
                    let is_stdout = completion_key == IOCP_KEY_STDOUT;
                    let (slot, sink) = if is_stdout {
                        (&mut stdout_slot, &mut *stdout_sink)
                    } else {
                        (&mut stderr_slot, &mut *stderr_sink)
                    };
                    handle_pipe_packet(ok, bytes_transferred, is_stdout, slot, sink, &mut hooks, true);
                }
                _ => {}
            }
        }

        if timed_out {
            if !reaped_done {
                reaped_helpers = count_non_console_helpers(&helper_pids);
            }
            unsafe {
                TerminateJobObject(self.job.raw(), 124);
                TerminateProcess(self.process.raw(), 124);
            }
        }
        if timed_out || left_open {
            stdout_slot.cancel_io();
            stderr_slot.cancel_io();

            // Bounded drain of cancelled/in-flight completions so OVERLAPPED buffers retire cleanly.
            let drain_dl = Instant::now() + Duration::from_millis(50);
            while stdout_slot.pending || stderr_slot.pending {
                let now = Instant::now();
                if now >= drain_dl {
                    break;
                }
                let mut bytes_transferred: u32 = 0;
                let mut completion_key: usize = 0;
                let mut lp_overlapped: *mut OVERLAPPED = null_mut();
                let ok = unsafe {
                    GetQueuedCompletionStatus(
                        self.iocp.raw(),
                        &mut bytes_transferred,
                        &mut completion_key,
                        &mut lp_overlapped,
                        compute_wait_ms(Some(drain_dl), now),
                    )
                };
                if ok == 0 && lp_overlapped.is_null() {
                    break;
                }
                if completion_key == IOCP_KEY_STDOUT || completion_key == IOCP_KEY_STDERR {
                    let is_stdout = completion_key == IOCP_KEY_STDOUT;
                    let (slot, sink) = if is_stdout {
                        (&mut stdout_slot, &mut *stdout_sink)
                    } else {
                        (&mut stderr_slot, &mut *stderr_sink)
                    };
                    handle_pipe_packet(ok, bytes_transferred, is_stdout, slot, sink, &mut hooks, false);
                }
            }
        }

        if timed_out {
            let limit = match mode {
                ChildMode::OneShot => STOPPED_COMMAND_REAP,
                ChildMode::Session => STOPPED_SESSION_REAP,
            };
            self.wait_until_gone(&helper_handles, Some(Instant::now() + limit), None);
        } else if mode == ChildMode::Session {
            if !job_zero {
                // The completion port failed: nothing is left to observe the job with.
                unsafe {
                    TerminateJobObject(self.job.raw(), 1);
                }
            }
            self.wait_until_gone(&helper_handles, deadline, Some(abort_flag));
        }

        drop(_abort_guard);
        drop(stdout_slot);
        drop(stderr_slot);

        let exit_code = if timed_out {
            124
        } else {
            primary_exit_code.unwrap_or_else(|| read_primary_exit_code(&self.process))
        };

        ChildOutcome {
            exit_code,
            reaped_helpers,
            timed_out,
        }
    }

    /// Waits until the job is empty and the main process and `helpers` are signalled.
    fn wait_until_gone(
        &self,
        helpers: &[OwnedHandle],
        deadline: Option<Instant>,
        abort: Option<&AtomicBool>,
    ) {
        while !(is_signalled(&self.process)
            && helpers.iter().all(is_signalled)
            && active_process_count(&self.job).is_none_or(|n| n == 0))
        {
            if deadline.is_some_and(|dl| Instant::now() >= dl)
                || abort.is_some_and(|a| a.load(Ordering::Acquire))
            {
                return;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

fn is_signalled(process: &OwnedHandle) -> bool {
    !process.is_valid() || unsafe { WaitForSingleObject(process.raw(), 0) } == 0
}

/// Opens `pid` for waiting if it belongs to `job` (a reused process ID does not).
fn open_job_member(pid: u32, job: &OwnedHandle) -> Option<OwnedHandle> {
    let raw = unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return None;
    }
    let handle = OwnedHandle(raw);
    let mut member = 0;
    let ok = unsafe { IsProcessInJob(handle.raw(), job.raw(), &mut member) };
    (ok != 0 && member != 0).then_some(handle)
}

/// Number of live processes in `job`, or `None` if Windows cannot tell.
pub(crate) fn active_process_count(job: &OwnedHandle) -> Option<u32> {
    if !job.is_valid() {
        return None;
    }
    let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        QueryInformationJobObject(
            job.raw(),
            JobObjectBasicAccountingInformation,
            (&raw mut info) as *mut c_void,
            std::mem::size_of_val(&info) as u32,
            null_mut(),
        )
    };
    (ok != 0).then_some(info.ActiveProcesses)
}

/// Number of live processes in `job`, not counting the console hosts Windows adds.
pub(crate) fn live_helper_count(job: &OwnedHandle) -> usize {
    // JOBOBJECT_BASIC_PROCESS_ID_LIST: two u32 counts, then the pointer-sized process IDs.
    const MAX_IDS: usize = 256;
    #[repr(C)]
    struct IdList {
        assigned: u32,
        listed: u32,
        ids: [usize; MAX_IDS],
    }
    if !job.is_valid() {
        return 0;
    }
    let mut list = IdList {
        assigned: 0,
        listed: 0,
        ids: [0; MAX_IDS],
    };
    // A longer list fails with ERROR_MORE_DATA but still fills the buffer.
    unsafe {
        QueryInformationJobObject(
            job.raw(),
            JobObjectBasicProcessIdList,
            (&raw mut list) as *mut c_void,
            std::mem::size_of::<IdList>() as u32,
            null_mut(),
        );
    }
    let listed = (list.listed as usize).min(MAX_IDS);
    let unlisted = (list.assigned as usize).saturating_sub(listed);
    list.ids[..listed]
        .iter()
        .filter(|&&pid| !is_ignored_or_exited_helper_pid(pid as u32))
        .count()
        + unlisted
}

fn handle_pipe_packet(
    ok: i32,
    bytes_transferred: u32,
    is_stdout: bool,
    slot: &mut PipeReadSlot,
    sink: &mut PipeSink,
    hooks: &mut ChildHooks<'_>,
    reissue: bool,
) {
    slot.pending = false;
    if ok != 0 {
        if bytes_transferred == 0 {
            slot.eof = true;
            hooks.notify_pipe_eof(is_stdout);
        } else {
            let n = (bytes_transferred as usize).min(slot.buf.len());
            sink.push(&slot.buf[..n]);
            if reissue {
                if !slot.issue_read() {
                    hooks.notify_pipe_eof(is_stdout);
                }
            } else {
                slot.eof = true;
                hooks.notify_pipe_eof(is_stdout);
            }
        }
    } else {
        if bytes_transferred > 0 {
            let n = (bytes_transferred as usize).min(slot.buf.len());
            sink.push(&slot.buf[..n]);
        }
        slot.eof = true;
        hooks.notify_pipe_eof(is_stdout);
    }
}

fn read_primary_exit_code(process: &OwnedHandle) -> i32 {
    if !process.is_valid() {
        return 1;
    }
    unsafe {
        // Ensure kernel process object teardown has finalized exit code (avoids STILL_ACTIVE race).
        WaitForSingleObject(process.raw(), 50);
        let mut raw_code: u32 = 1;
        GetExitCodeProcess(process.raw(), &mut raw_code);
        raw_code as i32
    }
}

fn is_ignored_or_exited_helper_pid(pid: u32) -> bool {
    let h_raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h_raw.is_null() {
        // When a short-lived helper (e.g. conhost.exe) finishes tearing down before its
        // JOB_OBJECT_MSG_EXIT_PROCESS packet is popped from the IOCP, OpenProcess fails with
        // ERROR_INVALID_PARAMETER because the PID no longer exists.
        return unsafe { GetLastError() } == ERROR_INVALID_PARAMETER;
    }
    let proc_h = OwnedHandle(h_raw);
    let mut exit_code: u32 = 0;
    if unsafe { GetExitCodeProcess(proc_h.raw(), &mut exit_code) } == 0
        || exit_code != STILL_ACTIVE as u32
    {
        return true; // Already exited; don't count as a surviving helper.
    }
    let mut img_buf = [0u16; 1024];
    let mut img_len = img_buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(proc_h.raw(), 0, img_buf.as_mut_ptr(), &mut img_len) }
        != 0
    {
        let full = OsString::from_wide(&img_buf[..img_len as usize]);
        let base = Path::new(&full)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_ascii_lowercase())
            .unwrap_or_default();
        if base == "conhost.exe" || base == "openconsole.exe" {
            return true;
        }
    } else if unsafe { GetExitCodeProcess(proc_h.raw(), &mut exit_code) } == 0
        || exit_code != STILL_ACTIVE as u32
    {
        return true; // Exited between the first check and image-name query.
    }
    false
}

fn count_non_console_helpers(helper_pids: &HashSet<u32>) -> usize {
    helper_pids
        .iter()
        .filter(|&&pid| !is_ignored_or_exited_helper_pid(pid))
        .count()
}

/// Reads bytes from a Win32 pipe handle up to `MAX_PIPE_CAPTURE_BYTES`, draining any excess until EOF.
#[allow(dead_code)]
pub fn read_pipe_to_end(handle: OwnedHandle) -> Vec<u8> {
    read_pipe_to_end_with_cap(handle, MAX_PIPE_CAPTURE_BYTES)
}

fn read_pipe_to_end_with_cap(handle: OwnedHandle, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            ReadFile(
                handle.raw(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read_bytes,
                null_mut(),
            )
        };
        if ok == 0 || read_bytes == 0 {
            break;
        }
        let n = read_bytes as usize;
        if out.len() < max_bytes {
            let take = n.min(max_bytes - out.len());
            out.extend_from_slice(&buf[..take]);
        }
        // Keep draining excess bytes until EOF so the child process does not block on WriteFile.
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAbortReason {
    TimedOut,
    Cancelled,
    Shutdown,
    Io,
}

#[derive(Debug)]
pub struct OverlappedWriteError {
    pub bytes_written: usize,
    pub reason: WriteAbortReason,
    pub message: String,
    pub delivery_uncertain: bool,
}

fn wait_for_write(
    events: &[HANDLE],
    started: Instant,
    stall_timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Option<WriteAbortReason> {
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Some(WriteAbortReason::Cancelled);
        }
        let remaining = stall_timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Some(WriteAbortReason::TimedOut);
        }
        let wait_ms = remaining.as_millis().clamp(1, 25) as u32;
        match unsafe { WaitForMultipleObjects(events.len() as u32, events.as_ptr(), 0, wait_ms) } {
            0 => return None,
            1 => return Some(WriteAbortReason::Shutdown),
            WAIT_TIMEOUT_WIN32 => continue,
            _ => return Some(WriteAbortReason::Io),
        }
    }
}

/// Writes to an overlapped session pipe. Each completed chunk renews the stall budget.
pub fn write_all_handle_overlapped_timeout(
    handle: &OwnedHandle,
    data: &[u8],
    stall_timeout: Duration,
    cancel: Option<&AtomicBool>,
    shutdown_event: Option<&OwnedHandle>,
) -> Result<(), OverlappedWriteError> {
    let io_event = create_manual_reset_event().map_err(|message| OverlappedWriteError {
        bytes_written: 0,
        reason: WriteAbortReason::Io,
        message,
        delivery_uncertain: false,
    })?;
    let events = [
        io_event.raw(),
        shutdown_event.map_or(null_mut(), OwnedHandle::raw),
    ];
    let events = &events[..1 + usize::from(shutdown_event.is_some())];
    let mut written = 0;
    while written < data.len() {
        let failure = |reason, message| OverlappedWriteError {
            bytes_written: written,
            reason,
            message,
            delivery_uncertain: false,
        };
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err(failure(
                WriteAbortReason::Cancelled,
                "write cancelled".into(),
            ));
        }
        if shutdown_event.is_some_and(|event| unsafe { WaitForSingleObject(event.raw(), 0) } == 0) {
            return Err(failure(
                WriteAbortReason::Shutdown,
                "session shutting down".into(),
            ));
        }
        if unsafe { ResetEvent(io_event.raw()) } == 0 {
            return Err(failure(
                WriteAbortReason::Io,
                format!("ResetEvent failed: {}", std::io::Error::last_os_error()),
            ));
        }

        let chunk = &data[written..];
        let mut ov = OVERLAPPED {
            hEvent: io_event.raw(),
            ..Default::default()
        };
        let started = Instant::now();
        // The stack slot, event and borrowed bytes stay live and unmoved until the
        // single GetOverlappedResult below, including on every wait failure.
        let ok = unsafe {
            WriteFile(
                handle.raw(),
                chunk.as_ptr(),
                chunk.len().min(8192) as u32,
                null_mut(),
                &mut ov,
            )
        };
        let abort = if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(failure(
                    WriteAbortReason::Io,
                    format!("WriteFile failed: OS error {err}"),
                ));
            }
            wait_for_write(events, started, stall_timeout, cancel)
        } else {
            None
        };
        if abort.is_some() {
            // Cancellation may lose a race to completion. Always drain the request
            // before returning or reusing the buffer, even if CancelIoEx fails.
            unsafe { CancelIoEx(handle.raw(), &ov) };
        }
        let mut partial = 0;
        let completed = unsafe { GetOverlappedResult(handle.raw(), &ov, &mut partial, 1) } != 0;
        let error = if completed {
            0
        } else {
            unsafe { GetLastError() }
        };
        written += partial as usize;
        if let Some(reason) = abort {
            let message = match reason {
                WriteAbortReason::TimedOut => format!(
                    "write timed out after {}ms without progress",
                    stall_timeout.as_millis()
                ),
                WriteAbortReason::Cancelled => "write cancelled".into(),
                WriteAbortReason::Shutdown => "session shutting down".into(),
                WriteAbortReason::Io => "waiting for stdin failed".into(),
            };
            return Err(OverlappedWriteError {
                bytes_written: written,
                reason,
                message,
                delivery_uncertain: !completed && error != ERROR_OPERATION_ABORTED,
            });
        }
        if !completed || partial == 0 {
            return Err(OverlappedWriteError {
                bytes_written: written,
                reason: WriteAbortReason::Io,
                message: if completed {
                    "WriteFile wrote 0 bytes".into()
                } else {
                    format!("GetOverlappedResult failed: OS error {error}")
                },
                delivery_uncertain: !completed,
            });
        }
    }
    Ok(())
}

/// Writes bytes to a Win32 pipe handle.
pub fn write_all_handle(handle: &OwnedHandle, mut data: &[u8]) -> Result<(), String> {
    while !data.is_empty() {
        let mut written: u32 = 0;
        let chunk = data.len().min(u32::MAX as usize) as u32;
        let ok = unsafe {
            WriteFile(
                handle.raw(),
                data.as_ptr(),
                chunk,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!("WriteFile failed: OS error {}", unsafe {
                GetLastError()
            }));
        }
        if written == 0 {
            return Err("WriteFile wrote 0 bytes".to_string());
        }
        data = &data[written as usize..];
    }
    Ok(())
}

/// Runs an external Windows executable with overlapped named-pipe isolation, a Job-associated IOCP,
/// and deterministic `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` draining.
#[allow(clippy::too_many_arguments)]
pub fn run_external<R: Read + Send + 'static>(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    stdin_reader: Option<R>,
    deadline: Option<Instant>,
    abort_flag: &AtomicBool,
    abort_event: Option<&OwnedHandle>,
) -> Result<ExternalResult, String> {
    run_external_with_cap(
        program,
        args,
        cwd,
        env,
        stdin_reader,
        deadline,
        abort_flag,
        abort_event,
        MAX_PIPE_CAPTURE_BYTES,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_external_with_cap<R: Read + Send + 'static>(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    stdin_reader: Option<R>,
    deadline: Option<Instant>,
    abort_flag: &AtomicBool,
    abort_event: Option<&OwnedHandle>,
    max_pipe_bytes: usize,
    tap: Option<&OutputTap>,
) -> Result<ExternalResult, String> {
    if abort_flag.load(Ordering::Relaxed) || deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Ok(ExternalResult {
            stdout: Vec::new(),
            stderr: Vec::new(),
            truncated_stdout_bytes: 0,
            truncated_stderr_bytes: 0,
            exit_code: 124,
            reaped_helpers: 0,
            timed_out: true,
        });
    }

    let mut child = ManagedChild::spawn(program, args, cwd, env, ChildMode::OneShot)?;
    let stdin_handle = child.take_stdin_write().expect("stdin_write");

    let stdin_thread = match stdin_reader {
        Some(mut reader) => Some(thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if write_all_handle(&stdin_handle, &buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
            drop(stdin_handle);
        })),
        None => {
            drop(stdin_handle);
            None
        }
    };

    let sink = |stream| PipeSink::tapped(max_pipe_bytes, tap.cloned().map(|tap| (tap, stream)));
    let (mut stdout_sink, mut stderr_sink) = (sink(Stream::Stdout), sink(Stream::Stderr));
    let outcome = child.drive(
        ChildMode::OneShot,
        &mut stdout_sink,
        &mut stderr_sink,
        deadline,
        (abort_flag, abort_event),
        ChildHooks::default(),
    );

    // Dropping child triggers JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and closes any remaining handles.
    drop(child);
    // Detach stdin_thread so an unclosed upstream pipe never deadlocks after child exit/timeout.
    drop(stdin_thread);

    Ok(ExternalResult {
        stdout: stdout_sink.take_bytes(),
        stderr: stderr_sink.take_bytes(),
        truncated_stdout_bytes: stdout_sink.dropped_bytes(),
        truncated_stderr_bytes: stderr_sink.dropped_bytes(),
        exit_code: outcome.exit_code,
        reaped_helpers: outcome.reaped_helpers,
        timed_out: outcome.timed_out,
    })
}

/// Inspects the Windows volume hosting `path` (e.g. `F:\`, `NTFS` vs `ReFS` Dev Drive).
pub fn inspect_volume(path: &Path) -> Option<(String, String, bool)> {
    let wide = to_wide_null(path.as_os_str());
    let mut root_buf = [0u16; 260];
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), root_buf.as_mut_ptr(), root_buf.len() as u32) };
    if ok == 0 {
        return None;
    }
    let root_len = root_buf.iter().position(|&c| c == 0).unwrap_or(root_buf.len());
    let root_str = OsString::from_wide(&root_buf[..root_len])
        .to_string_lossy()
        .into_owned();

    let mut fs_buf = [0u16; 64];
    let ok2 = unsafe {
        GetVolumeInformationW(
            root_buf.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };
    if ok2 == 0 {
        return Some((root_str, "Unknown".to_string(), false));
    }
    let fs_len = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
    let fs_name = OsString::from_wide(&fs_buf[..fs_len])
        .to_string_lossy()
        .into_owned();
    let is_refs = fs_name.eq_ignore_ascii_case("ReFS");
    Some((root_str, fs_name, is_refs))
}

/// Terminates a running Job Object immediately (used by `session.rs`).
pub fn terminate_job(job: &OwnedHandle, exit_code: u32) {
    if job.is_valid() {
        unsafe {
            TerminateJobObject(job.raw(), exit_code);
        }
    }
}

/// Waits indefinitely on a process handle and returns its exit code (compat helper).
#[allow(dead_code)]
pub fn wait_process_exit(process: &OwnedHandle) -> i32 {
    if !process.is_valid() {
        return 1;
    }
    unsafe {
        WaitForSingleObject(process.raw(), INFINITE);
        let mut code: u32 = 1;
        GetExitCodeProcess(process.raw(), &mut code);
        code as i32
    }
}

fn compute_wait_ms(deadline: Option<Instant>, now: Instant) -> u32 {
    match deadline {
        None => INFINITE,
        Some(dl) => {
            if now >= dl {
                0
            } else {
                let rem = dl.duration_since(now).as_millis();
                rem.max(1).min((u32::MAX - 1) as u128) as u32
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_batch_arg_rejects_batbadbut_and_quotes_safe_spaces() {
        let comspec = Path::new(r"C:\Windows\System32\cmd.exe");
        let script = Path::new(r"C:\tools\demo.cmd");
        let bad_args = vec![OsString::from(r#"a"&calc.exe"#)];
        assert!(build_cmd_batch_command_line(comspec, script, &bad_args).is_err());

        let nl_args = vec![OsString::from("line1\nline2")];
        assert!(build_cmd_batch_command_line(comspec, script, &nl_args).is_err());

        let ok_args = vec![OsString::from("hello world"), OsString::from("--flag=1")];
        let wide = build_cmd_batch_command_line(comspec, script, &ok_args).unwrap();
        let text = String::from_utf16_lossy(&wide[..wide.len() - 1]);
        assert!(text.contains(r#"/d /s /c ""C:\tools\demo.cmd" "hello world" "--flag=1"""#));
    }

    #[test]
    fn env_block_dedups_case_insensitively_and_skips_invalid_eq() {
        let mut env = HashMap::new();
        env.insert(OsString::from("Path"), OsString::from("A"));
        env.insert(OsString::from("PATH"), OsString::from("B"));
        env.insert(OsString::from("BAD=KEY"), OsString::from("X"));
        env.insert(OsString::from("=C:"), OsString::from(r"C:\"));
        let block = build_env_block(&env);
        let decoded = String::from_utf16_lossy(&block);
        let entries: Vec<&str> = decoded.split('\0').filter(|s| !s.is_empty()).collect();
        assert_eq!(entries.iter().filter(|e| e.to_ascii_uppercase().starts_with("PATH=")).count(), 1);
        assert!(entries.contains(&"=C:=C:\\"));
        assert!(!entries.iter().any(|e| e.contains("BAD=KEY")));
    }

    #[test]
    fn resolve_executable_prefers_pathext_over_extensionless_shim() {
        let base = std::env::temp_dir().join(format!("fastsh_rw_pathext_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let bin = base.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("tool"), "#!/bin/sh\n").unwrap();
        std::fs::write(bin.join("tool.cmd"), "@echo ok\r\n").unwrap();

        let mut env = HashMap::new();
        env.insert(OsString::from("PATHEXT"), OsString::from(".EXE;.CMD"));
        let resolved = resolve_executable(OsStr::new("bin/tool"), &base, &env).unwrap();
        assert_eq!(
            resolved.file_name().unwrap().to_string_lossy().to_ascii_lowercase(),
            "tool.cmd"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn sub_millisecond_deadline_clamps_wait_to_at_least_one_ms() {
        let now = Instant::now();
        let sub_ms = now + Duration::from_micros(250);
        assert_eq!(compute_wait_ms(Some(sub_ms), now), 1);
        assert_eq!(compute_wait_ms(Some(now), now), 0);
        assert_eq!(compute_wait_ms(None, now), INFINITE);
    }

    #[test]
    fn cmd_batch_blocks_cross_arg_batbadbut_neutralizes_percent_and_enforces_bounds() {
        let comspec = Path::new(r"C:\Windows\System32\cmd.exe");
        let script = Path::new(r"C:\tools\demo.cmd");

        // Cross-argument BatBadBut: arg1 ends with `"`, arg2 starts with `&`.
        let cross_arg = vec![OsString::from("foo\""), OsString::from("&calc.exe")];
        assert!(build_cmd_batch_command_line(comspec, script, &cross_arg).is_err());

        // Embedded NUL rejected in both batch and regular command lines.
        let mut nul_os = OsString::from("abc");
        nul_os.push("\0def");
        assert!(
            build_cmd_batch_command_line(comspec, script, std::slice::from_ref(&nul_os)).is_err()
        );
        assert!(build_command_line(
            Path::new(r"C:\Windows\System32\cmd.exe"),
            &[nul_os],
            Path::new(".")
        )
        .is_err());

        // Neutralize %VAR% expansion inside cmd.exe /d /s /c.
        let pct_args = vec![OsString::from("%OS%")];
        let wide = build_cmd_batch_command_line(comspec, script, &pct_args).unwrap();
        let text = String::from_utf16_lossy(&wide[..wide.len() - 1]);
        assert!(!text.contains("\"%OS%\""), "unneutralized %OS% in {text}");
        assert!(text.contains("%%cd:~,%OS%%cd:~,%"), "expected %%cd:~,% neutralization in {text}");

        // Enforce cmd.exe 8,191-char bound and Win32 32,767 UTF-16 bound.
        let too_long_cmd = vec![OsString::from("a".repeat(8_200))];
        assert!(build_cmd_batch_command_line(comspec, script, &too_long_cmd).is_err());
        let too_long_win32 = vec![OsString::from("a".repeat(32_800))];
        assert!(build_command_line(
            Path::new(r"C:\tools\app.exe"),
            &too_long_win32,
            Path::new(".")
        )
        .is_err());
    }

    #[test]
    fn cmd_batch_shim_executes_without_expanding_percent_vars() {
        let base = std::env::temp_dir().join(format!("fastsh_rw_pct_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let bat = base.join("echo_arg.cmd");
        std::fs::write(&bat, "@echo off\r\necho ARG=%1\r\n").unwrap();

        let env = cached_process_env();
        let abort = AtomicBool::new(false);
        let res = run_external::<std::io::Empty>(
            &bat,
            &[OsString::from("%OS%")],
            &base,
            &env,
            None,
            Some(Instant::now() + Duration::from_secs(5)),
            &abort,
            None,
        )
        .unwrap();
        let stdout = String::from_utf8_lossy(&res.stdout);
        assert_eq!(res.exit_code, 0);
        assert!(
            stdout.contains("%OS%") && !stdout.contains("Windows_NT"),
            "expected literal %OS% without expansion, got: {stdout:?}"
        );
        assert_eq!(res.reaped_helpers, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn count_non_console_helpers_ignores_exited_pids_and_counts_live_non_console_pids() {
        let mut set = HashSet::new();
        // Invalid/exited PID (not a multiple of 4, guaranteed absent on Windows) -> OpenProcess
        // returns ERROR_INVALID_PARAMETER and must NOT be counted as a surviving helper.
        set.insert(u32::MAX - 1);
        assert_eq!(count_non_console_helpers(&set), 0);

        // Current test binary is a live non-console process -> must be counted.
        set.insert(std::process::id());
        assert_eq!(count_non_console_helpers(&set), 1);
    }

    #[test]
    fn read_pipe_to_end_caps_buffer_and_drains_excess_cleanly() {
        let (read_h, write_h) = create_pipe_pair().unwrap();
        let writer = thread::spawn(move || {
            let chunk = vec![b'Z'; 4096];
            for _ in 0..8 {
                write_all_handle(&write_h, &chunk).unwrap();
            }
            drop(write_h);
        });
        let captured = read_pipe_to_end_with_cap(read_h, 1024);
        writer.join().expect("writer should finish draining without broken pipe");
        assert_eq!(captured.len(), 1024);
        assert!(captured.iter().all(|&b| b == b'Z'));
    }

    #[test]
    fn resolve_executable_filters_non_exec_honors_env_pathext_dotted_and_stale_cache() {
        let base = std::env::temp_dir().join(format!("fastsh_rw_res_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir1 = base.join("d1");
        let dir2 = base.join("d2");
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();

        // Non-executable .js/.vbs must be skipped even if listed in PATHEXT.
        std::fs::write(dir2.join("widget.js"), "console.log(1);\n").unwrap();
        std::fs::write(dir2.join("widget.vbs"), "WScript.Echo 1\n").unwrap();
        std::fs::write(dir2.join("widget.cmd"), "@echo ok\r\n").unwrap();

        // Dotted shim foo.bar.cmd
        std::fs::write(dir2.join("foo.bar.cmd"), "@echo dotted\r\n").unwrap();

        // Both .exe and .cmd in dir2 to test per-command PATHEXT precedence
        std::fs::write(dir2.join("dual.exe"), b"MZ").unwrap();
        std::fs::write(dir2.join("dual.cmd"), "@echo cmd\r\n").unwrap();

        let path_val = std::env::join_paths([&dir1, &dir2]).unwrap();
        let mut env = HashMap::new();
        env.insert(OsString::from("PATH"), path_val.clone());
        env.insert(OsString::from("PATHEXT"), OsString::from(".JS;.VBS;.CMD;.EXE"));

        let w = resolve_executable(OsStr::new("widget"), &base, &env).unwrap();
        assert_eq!(w.file_name().unwrap().to_string_lossy().to_ascii_lowercase(), "widget.cmd");

        let d = resolve_executable(OsStr::new("foo.bar"), &base, &env).unwrap();
        assert_eq!(d.file_name().unwrap().to_string_lossy().to_ascii_lowercase(), "foo.bar.cmd");

        let dual_cmd = resolve_executable(OsStr::new("dual"), &base, &env).unwrap();
        assert_eq!(dual_cmd.file_name().unwrap().to_string_lossy().to_ascii_lowercase(), "dual.cmd");

        // Flip per-command PATHEXT to .EXE;.CMD -> must resolve dual.exe instead of dual.cmd
        env.insert(OsString::from("PATHEXT"), OsString::from(".EXE;.CMD"));
        let dual_exe = resolve_executable(OsStr::new("dual"), &base, &env).unwrap();
        assert_eq!(dual_exe.file_name().unwrap().to_string_lossy().to_ascii_lowercase(), "dual.exe");

        // Now shadow widget.cmd in earlier PATH dir1 and ensure stale PATH_CACHE is invalidated.
        thread::sleep(Duration::from_millis(20));
        std::fs::write(dir1.join("widget.cmd"), "@echo shadowed\r\n").unwrap();
        let w_shadowed = resolve_executable(OsStr::new("widget"), &base, &env).unwrap();
        assert_eq!(w_shadowed, dir1.join("widget.cmd"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn path_cache_keeps_cwd_prefix_dir_when_cwd_is_a_path_entry() {
        let base = std::env::temp_dir().join(format!("fastsh_rw_cwdpath_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir1 = base.join("d1");
        let dir2 = base.join("d2");
        let other = base.join("other");
        for d in [&dir1, &dir2, &other] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(dir2.join("cwdpathprobe.cmd"), "@echo d2\r\n").unwrap();

        let mut env = HashMap::new();
        env.insert(OsString::from("PATH"), std::env::join_paths([&dir1, &dir2]).unwrap());
        env.insert(OsString::from("PATHEXT"), OsString::from(".CMD;.EXE"));

        // Caller cwd == PATH entry dir1: the dir2 hit is cached as a global entry.
        let first = resolve_executable(OsStr::new("cwdpathprobe"), &dir1, &env).unwrap();
        assert_eq!(first, dir2.join("cwdpathprobe.cmd"));

        // A later shim in PATH dir1 shadows dir2 for every caller, including other cwds.
        thread::sleep(Duration::from_millis(20));
        std::fs::write(dir1.join("cwdpathprobe.cmd"), "@echo d1\r\n").unwrap();
        let shadowed = resolve_executable(OsStr::new("cwdpathprobe"), &other, &env).unwrap();
        assert_eq!(shadowed, dir1.join("cwdpathprobe.cmd"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn outbound_pipe_inherits_only_the_client_and_shutdown_interrupts_a_pending_write() {
        use windows_sys::Win32::Foundation::GetHandleInformation;
        use windows_sys::Win32::System::Pipes::PeekNamedPipe;

        let (server, client, _) = create_overlapped_pipe_pair(PipeDirection::Outbound).unwrap();
        for (handle, inheritable) in [(&server, false), (&client, true)] {
            let mut flags = 0;
            assert_ne!(unsafe { GetHandleInformation(handle.raw(), &mut flags) }, 0);
            assert_eq!(flags & HANDLE_FLAG_INHERIT != 0, inheritable);
        }
        let event = Arc::new(create_manual_reset_event().unwrap());
        let shutdown = event.clone();
        let writer = thread::spawn(move || {
            let data = vec![b'x'; 200 * 1024];
            write_all_handle_overlapped_timeout(
                &server,
                &data,
                Duration::from_secs(10),
                None,
                Some(&shutdown),
            )
        });
        let start = Instant::now();
        loop {
            let mut available = 0;
            let ok = unsafe {
                PeekNamedPipe(
                    client.raw(),
                    null_mut(),
                    0,
                    null_mut(),
                    &mut available,
                    null_mut(),
                )
            };
            assert_ne!(ok, 0);
            if available >= 64 * 1024 {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(2));
            thread::sleep(Duration::from_millis(5));
        }
        let interrupted = Instant::now();
        signal_event(&event);
        let err = writer.join().unwrap().unwrap_err();
        assert_eq!(err.reason, WriteAbortReason::Shutdown);
        assert!(err.bytes_written >= 64 * 1024 && err.bytes_written < 200 * 1024);
        assert!(interrupted.elapsed() < Duration::from_secs(2));
        drop(client);
    }

    #[test]
    fn overlapped_named_pipe_is_unique_and_single_instance() {
        let (s1, c1, name1) = create_overlapped_pipe_pair(PipeDirection::Inbound).unwrap();
        let (s2, c2, name2) = create_overlapped_pipe_pair(PipeDirection::Inbound).unwrap();
        assert!(name1.starts_with(r"\\.\pipe\fastsh-"));
        assert!(name2.starts_with(r"\\.\pipe\fastsh-"));
        assert_ne!(name1, name2);

        // nMaxInstances = 1: a second CreateFileW on pipe 1 must fail while instance 1 is connected.
        let pipe1_w = to_wide_null(OsStr::new(&name1));
        let second = unsafe {
            CreateFileW(
                pipe1_w.as_ptr(),
                GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        assert_eq!(second, INVALID_HANDLE_VALUE);
        drop(c1);
        drop(s1);
        drop(c2);
        drop(s2);
    }

    #[test]
    fn managed_child_fast_exit_captures_large_output_completely_without_truncation() {
        let comspec = resolve_comspec(&cached_process_env());
        let env = cached_process_env();
        let abort = AtomicBool::new(false);
        let cwd = std::env::temp_dir();

        // Print 1500 lines (>100KB total across stdout + stderr) and exit immediately.
        let cmd = "for /L %i in (1,1,1500) do @(echo OUT_%i_0123456789ABCDEF0123456789ABCDEF & echo ERR_%i_0123456789ABCDEF 1>&2)";
        let res = run_external::<std::io::Empty>(
            &comspec,
            &[
                OsString::from("/d"),
                OsString::from("/c"),
                OsString::from(cmd),
            ],
            &cwd,
            &env,
            None,
            Some(Instant::now() + Duration::from_secs(10)),
            &abort,
            None,
        )
        .unwrap();

        assert_eq!(res.exit_code, 0);
        assert!(!res.timed_out);
        assert_eq!(res.reaped_helpers, 0);
        let stdout = String::from_utf8_lossy(&res.stdout);
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(stdout.contains("OUT_1_0123456789ABCDEF"));
        assert!(
            stdout.contains("OUT_1500_0123456789ABCDEF"),
            "missing tail stdout line (len={})",
            res.stdout.len()
        );
        assert!(stderr.contains("ERR_1_0123456789ABCDEF"));
        assert!(
            stderr.contains("ERR_1500_0123456789ABCDEF"),
            "missing tail stderr line (len={})",
            res.stderr.len()
        );
    }

    #[test]
    fn managed_child_pipe_sink_capped_drains_noisy_child_cleanly() {
        let comspec = resolve_comspec(&cached_process_env());
        let env = cached_process_env();
        let abort = AtomicBool::new(false);
        let cwd = std::env::temp_dir();

        let cmd = "for /L %i in (1,1,1000) do @(echo NOISY_OUT_%i_0123456789ABCDEF0123456789ABCDEF & echo NOISY_ERR_%i_0123456789ABCDEF0123456789ABCDEF 1>&2)";
        let res = run_external_with_cap::<std::io::Empty>(
            &comspec,
            &[
                OsString::from("/d"),
                OsString::from("/c"),
                OsString::from(cmd),
            ],
            &cwd,
            &env,
            None,
            Some(Instant::now() + Duration::from_secs(10)),
            &abort,
            None,
            2048,
            None,
        )
        .unwrap();

        assert_eq!(res.exit_code, 0);
        assert!(!res.timed_out);
        assert_eq!(res.stdout.len(), 2048);
        assert_eq!(res.stderr.len(), 2048);

        assert!(res.truncated_stdout_bytes > 0);
        assert!(res.truncated_stderr_bytes > 0);
    }

    #[test]
    fn capture_counts_every_discarded_byte_and_preserves_binary_tails() {
        let mut sink = PipeSink::capped(8);
        sink.push(b"12345");
        assert_eq!(sink.dropped_bytes(), 0);
        sink.push(b"67890");
        assert_eq!(sink.dropped_bytes(), 2);
        sink.push(b"abc");
        assert_eq!(sink.take_bytes(), b"12345678");
        assert_eq!(sink.dropped_bytes(), 5);

        let mut utf8_sink = PipeSink::capped(3);
        utf8_sink.push("a日".as_bytes());
        assert_eq!(utf8_sink.dropped_bytes(), 1);
        assert_eq!(utf8_sink.take_bytes(), b"a");
        assert_eq!(utf8_sink.dropped_bytes(), 3);

        let mut binary = PipeSink::capped(3);
        binary.push(b"\0\xe6\x97\xa5");
        assert_eq!(binary.take_bytes(), b"\0\xe6\x97");
        assert_eq!(binary.dropped_bytes(), 1);

        let mut empty = PipeSink::capped(0);
        empty.push(b"all");
        assert!(empty.take_bytes().is_empty());
        assert_eq!(empty.dropped_bytes(), 3);
    }

    #[test]
    fn managed_child_timeout_and_abort_event_cancel_cleanly() {
        let comspec = resolve_comspec(&cached_process_env());
        let env = cached_process_env();
        let cwd = std::env::temp_dir();

        // 1. Deadline timeout cancels pending overlapped I/O via CancelIoEx and kills job.
        let abort1 = AtomicBool::new(false);
        let t0 = Instant::now();
        let res1 = run_external::<std::io::Empty>(
            &comspec,
            &[
                OsString::from("/d"),
                OsString::from("/c"),
                OsString::from("ping -n 10 127.0.0.1 >nul"),
            ],
            &cwd,
            &env,
            None,
            Some(Instant::now() + Duration::from_millis(80)),
            &abort1,
            None,
        )
        .unwrap();
        assert!(res1.timed_out);
        assert_eq!(res1.exit_code, 124);
        assert!(t0.elapsed() < Duration::from_secs(2), "timeout took {:?}", t0.elapsed());

        // 2. abort_event wakes IOCP loop immediately with deadline = None.
        let abort2 = Arc::new(AtomicBool::new(false));
        let abort_ev = Arc::new(create_manual_reset_event().unwrap());
        let abort2_t = abort2.clone();
        let abort_ev_t = abort_ev.clone();
        let trigger = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            abort2_t.store(true, Ordering::Release);
            signal_event(&abort_ev_t);
        });
        let t1 = Instant::now();
        let res2 = run_external::<std::io::Empty>(
            &comspec,
            &[
                OsString::from("/d"),
                OsString::from("/c"),
                OsString::from("ping -n 10 127.0.0.1 >nul"),
            ],
            &cwd,
            &env,
            None,
            None,
            &abort2,
            Some(&abort_ev),
        )
        .unwrap();
        trigger.join().unwrap();
        assert!(res2.timed_out);
        assert_eq!(res2.exit_code, 124);
        assert!(t1.elapsed() < Duration::from_secs(2), "abort took {:?}", t1.elapsed());
    }

    #[test]
    fn managed_child_reaps_orphan_helper_via_job_iocp() {
        let comspec = resolve_comspec(&cached_process_env());
        let env = cached_process_env();
        let abort = AtomicBool::new(false);
        let cwd = std::env::temp_dir();

        let t0 = Instant::now();
        let res = run_external::<std::io::Empty>(
            &comspec,
            &[
                OsString::from("/d"),
                OsString::from("/c"),
                OsString::from("start /b ping -n 10 127.0.0.1 >nul & echo PRIMARY_OK"),
            ],
            &cwd,
            &env,
            None,
            Some(Instant::now() + Duration::from_secs(5)),
            &abort,
            None,
        )
        .unwrap();

        let stdout = String::from_utf8_lossy(&res.stdout);
        assert_eq!(res.exit_code, 0);
        assert!(!res.timed_out);
        assert!(stdout.contains("PRIMARY_OK"), "got stdout: {stdout:?}");
        assert!(
            res.reaped_helpers >= 1,
            "expected >=1 reaped helper, got {}",
            res.reaped_helpers
        );
        assert!(t0.elapsed() < Duration::from_secs(2), "orphan reap took {:?}", t0.elapsed());
    }

    /// Copies the pipe ends `child` writes to, as a program outside its job would hold them.
    fn copy_pipes(child: &ManagedChild) -> Vec<OwnedHandle> {
        use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS};
        use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        (1..=16_384usize)
            .filter_map(|n| {
                let mut copy = null_mut();
                let ok = unsafe {
                    DuplicateHandle(
                        child.process.raw(),
                        (n * 4) as HANDLE,
                        GetCurrentProcess(),
                        &mut copy,
                        0,
                        0,
                        DUPLICATE_SAME_ACCESS,
                    )
                };
                let copy = (ok != 0).then(|| OwnedHandle(copy))?;
                (unsafe { GetFileType(copy.raw()) } == FILE_TYPE_PIPE).then_some(copy)
            })
            .collect()
    }

    #[test]
    fn a_program_outside_the_job_cannot_keep_a_command_waiting() {
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        let env = cached_process_env();
        for chatty in [false, true] {
            let args = ["/d", "/c", "echo first& ping -n 2 127.0.0.1 >nul& echo last& exit 3"]
                .map(OsString::from);
            let mut child = ManagedChild::spawn(
                &resolve_comspec(&env),
                &args,
                &std::env::temp_dir(),
                &env,
                ChildMode::OneShot,
            )
            .unwrap();
            let held = copy_pipes(&child);
            assert!(!held.is_empty(), "no pipe found");
            let done = Arc::new(AtomicBool::new(false));
            let ended = done.clone();
            let writer = thread::spawn(move || {
                while !ended.load(Ordering::Acquire) {
                    if chatty {
                        for pipe in &held {
                            let mut n = 0;
                            unsafe { WriteFile(pipe.raw(), b"~".as_ptr(), 1, &mut n, null_mut()) };
                        }
                    }
                    thread::sleep(Duration::from_millis(if chatty { 0 } else { 5 }));
                }
            });
            let (mut out, mut err) = (PipeSink::capped(1 << 28), PipeSink::capped(1 << 28));
            let start = Instant::now();
            let outcome = child.drive(
                ChildMode::OneShot,
                &mut out,
                &mut err,
                Some(start + Duration::from_secs(60)),
                (&AtomicBool::new(false), None),
                ChildHooks::default(),
            );
            let took = start.elapsed();
            done.store(true, Ordering::Release);
            writer.join().unwrap();
            assert_eq!((outcome.exit_code, outcome.timed_out), (3, false));
            let text = String::from_utf8(out.take_bytes()).unwrap().replace('~', "");
            assert_eq!(text, "first\r\nlast\r\n");
            assert!(took < Duration::from_secs(30), "{chatty}: {took:?}");
        }
    }

    #[test]
    fn odd_colons_name_no_program_and_comspec_is_a_full_path() {
        for (name, stray) in [
            (r"C:\Windows\System32\cmd.exe", false),
            (r"\\?\C:\Windows\System32\cmd.exe", false),
            (r"\\server\share\tool.exe", false),
            (r"..\tool.exe", false),
            ("C:tool.exe", true),
            ("a.txt:tool.exe", true),
            (r"C:\dir\a.txt:tool.exe", true),
        ] {
            assert_eq!(has_stray_colon(name), stray, "{name}");
        }
        let env = |v: &str| HashMap::from([(OsString::from("ComSpec"), OsString::from(v))]);
        assert_eq!(resolve_comspec(&env(r"D:\x\cmd.exe")), Path::new(r"D:\x\cmd.exe"));
        assert_eq!(resolve_comspec(&env("evil.exe")), Path::new(r"C:\Windows\System32\cmd.exe"));
    }

    #[test]
    fn build_env_block_cached_reuses_identical_and_rebuilds_on_change() {
        let mut env1 = HashMap::new();
        env1.insert(OsString::from("FASTSH_ENV_TEST_A"), OsString::from("1"));
        env1.insert(OsString::from("FASTSH_ENV_TEST_B"), OsString::from("two"));

        let b1 = build_env_block_cached(&env1);
        let b2 = build_env_block_cached(&env1);
        assert!(Arc::ptr_eq(&b1, &b2), "identical env map should reuse Arc block");

        let mut env2 = env1.clone();
        env2.insert(OsString::from("FASTSH_ENV_TEST_B"), OsString::from("changed"));
        let b3 = build_env_block_cached(&env2);
        assert!(!Arc::ptr_eq(&b1, &b3), "mutated env map must rebuild block");
        assert_ne!(*b1, *b3);
    }

    #[test]
    fn program_on_path_wins_over_current_directory() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_path_shadow_{}",
            std::process::id()
        ));
        let dir_global = base.join("global_bin");
        let dir_cwd1 = base.join("cwd1");
        let dir_cwd2 = base.join("cwd2");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&dir_global).unwrap();
        std::fs::create_dir_all(&dir_cwd1).unwrap();
        std::fs::create_dir_all(&dir_cwd2).unwrap();

        let tool_name = "fastsh_shadow_probe_tool";
        let global_cmd = dir_global.join(format!("{tool_name}.cmd"));
        let local_cmd = dir_cwd2.join(format!("{tool_name}.cmd"));
        std::fs::write(&global_cmd, "@echo global\r\n").unwrap();
        std::fs::write(&local_cmd, "@echo local\r\n").unwrap();

        let mut env = HashMap::new();
        env.insert(OsString::from("PATH"), dir_global.as_os_str().to_os_string());
        env.insert(OsString::from("PATHEXT"), OsString::from(".CMD;.EXE"));

        let tool = OsStr::new(tool_name);
        // Cold from the directory that has its own copy, then warm, then warm from elsewhere.
        for cwd in [&dir_cwd2, &dir_cwd2, &dir_cwd1] {
            assert_eq!(resolve_executable(tool, cwd, &env).unwrap(), global_cmd);
        }
        assert_eq!(
            resolve_all_executables(tool, &dir_cwd2, &env),
            [global_cmd.clone(), local_cmd.clone()]
        );

        // A name with a path separator is that file.
        for name in [format!("./{tool_name}"), format!(".\\{tool_name}.cmd")] {
            let hit = resolve_executable(OsStr::new(&name), &dir_cwd2, &env).unwrap();
            assert!(hit.starts_with(&dir_cwd2), "{name}: {hit:?}");
        }

        // Without a match on PATH the current directory is used, and only for that directory.
        std::fs::remove_file(&global_cmd).unwrap();
        for _ in 0..2 {
            assert_eq!(
                resolve_executable(tool, &dir_cwd2, &env).unwrap(),
                local_cmd
            );
        }
        assert!(resolve_executable(tool, &dir_cwd1, &env).is_err());
        let mut no_cwd = env.clone();
        no_cwd.insert("NoDefaultCurrentDirectoryInExePath".into(), "1".into());
        assert!(resolve_executable(tool, &dir_cwd2, &no_cwd).is_err());

        // Installing the program on PATH later takes over from the cached local copy.
        thread::sleep(Duration::from_millis(20));
        std::fs::write(&global_cmd, "@echo global\r\n").unwrap();
        assert_eq!(
            resolve_executable(tool, &dir_cwd2, &env).unwrap(),
            global_cmd
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn node_cmd_shim_matcher_rejects_early_exit_and_modified_wrappers() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_shim_order_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let js = base.join("test.js");
        std::fs::write(&js, "console.log('ok');\n").unwrap();

        let bad_early = base.join("early.cmd");
        std::fs::write(
            &bad_early,
            "@echo off\r\nexit /b\r\nnode \"%~dp0\\test.js\" %*\r\n",
        )
        .unwrap();

        let bad_echo = base.join("extra_echo.cmd");
        std::fs::write(
            &bad_echo,
            "@echo off\r\necho CONTROL>nul\r\nnode \"%~dp0\\test.js\" %*\r\n",
        )
        .unwrap();

        let good_min = base.join("good.cmd");
        std::fs::write(&good_min, "@echo off\r\nnode \"%~dp0\\test.js\" %*\r\n").unwrap();

        let sibling_only = base.join("sibling_only.cmd");
        std::fs::write(
            &sibling_only,
            "@echo off\r\n\"%~dp0\\node.exe\" \"%~dp0\\test.js\" %*\r\n",
        )
        .unwrap();

        let env = cached_process_env();
        assert!(
            try_match_node_cmd_shim(&bad_early, &base, &env).is_none(),
            "wrapper with early exit /b must not be bypassed"
        );
        assert!(
            try_match_node_cmd_shim(&bad_echo, &base, &env).is_none(),
            "wrapper with extra command must not be bypassed"
        );
        // R2-P1-1: Direct `"%~dp0\node.exe"` wrapper without IF EXIST must NOT fall back to PATH
        // when sibling `node.exe` is absent.
        assert!(
            try_match_node_cmd_shim(&sibling_only, &base, &env).is_none(),
            "sibling-only node.exe wrapper must fall back to cmd.exe when sibling node.exe is absent"
        );
        // Good minimal wrapper matches when `node.exe` is available on PATH.
        if resolve_executable(OsStr::new("node"), &base, &env).is_ok() {
            assert!(
                try_match_node_cmd_shim(&good_min, &base, &env).is_some(),
                "clean minimal node wrapper should match"
            );
        }

        // R3-P1-3: `NoDefaultCurrentDirectoryInExePath` skips cwd lookup for bare `node` wrappers.
        let fake_cwd = base.join("cwd_with_node");
        let fake_path = base.join("path_with_node");
        std::fs::create_dir_all(&fake_cwd).unwrap();
        std::fs::create_dir_all(&fake_path).unwrap();
        let cwd_node = fake_cwd.join("node.exe");
        let path_node = fake_path.join("node.exe");
        std::fs::write(&cwd_node, b"MZ").unwrap();
        std::fs::write(&path_node, b"MZ").unwrap();

        let mut env_default = HashMap::new();
        env_default.insert(OsString::from("PATH"), fake_path.as_os_str().to_os_string());
        env_default.insert(OsString::from("PATHEXT"), OsString::from(".EXE;.CMD"));

        let mut env_nocwd = env_default.clone();
        env_nocwd.insert(
            OsString::from("NoDefaultCurrentDirectoryInExePath"),
            OsString::from("1"),
        );

        let (exe_default, _) = try_match_node_cmd_shim(&good_min, &fake_cwd, &env_default)
            .expect("default lookup matches PATH node before cwd node");
        assert_eq!(
            exe_default.to_string_lossy().to_ascii_lowercase(),
            path_node.to_string_lossy().to_ascii_lowercase()
        );
        let (exe_nocwd, _) = try_match_node_cmd_shim(&good_min, &fake_cwd, &env_nocwd)
            .expect("NoDefaultCurrentDirectoryInExePath lookup matches PATH node");
        assert_eq!(
            exe_nocwd.to_string_lossy().to_ascii_lowercase(),
            path_node.to_string_lossy().to_ascii_lowercase()
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn changed_just_now_saturates_near_u128_max() {
        assert!(changed_just_now(Some(u128::MAX)));
        assert!(!changed_just_now(Some(0)));
        assert!(!changed_just_now(None));
    }
}
