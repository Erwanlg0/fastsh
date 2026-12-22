use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::runner_win::{create_manual_reset_event, signal_event, OwnedHandle};
use parking_lot::{Condvar, Mutex, RwLock};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_IO_PENDING, ERROR_NOTIFY_ENUM_DIR, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileCaseSensitiveInfo, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo,
    GetFileInformationByHandle, GetFileInformationByHandleEx, ReadDirectoryChangesW,
    BY_HANDLE_FILE_INFORMATION, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_OLD_NAME, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_ID_BOTH_DIR_INFO, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SIZE, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, ResetEvent, SetThreadPriority, WaitForMultipleObjects, WaitForSingleObject,
    INFINITE, THREAD_PRIORITY_ABOVE_NORMAL,
};

const MAX_CACHE_CONTENT_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_SINGLE_CACHED_FILE_BYTES: usize = 512 * 1024;
const MAX_CACHED_TREE_ENTRIES: usize = 250_000;
const MAX_WATCHED_ROOTS: usize = 8;
const CACHE_SHARD_COUNT: usize = 16;
const MAX_CLOCK_REF: u8 = 3;
const BINARY_SENTINEL_COST_BYTES: usize = 256;

static EMPTY_BYTES: OnceLock<Arc<Vec<u8>>> = OnceLock::new();

fn empty_bytes() -> Arc<Vec<u8>> {
    EMPTY_BYTES.get_or_init(|| Arc::new(Vec::new())).clone()
}

/// Checks whether a leading byte sample looks binary (zero-byte NUL check with UTF-16 BOM guard).
#[inline]
pub(crate) fn is_binary_sample(sample: &[u8]) -> bool {
    if sample.starts_with(b"\xFF\xFE") || sample.starts_with(b"\xFE\xFF") {
        return false;
    }
    memchr::memchr(0, sample).is_some()
}

pub(crate) enum SearchReadResult {
    Bytes(Arc<Vec<u8>>),
    SkipBinary,
    StreamFromDisk,
}

type InFlightTreeMap = HashMap<TreeKey, Arc<(Mutex<bool>, Condvar)>>;

pub struct TreeBuildGuard {
    in_flight: Arc<Mutex<InFlightTreeMap>>,
    key: TreeKey,
    signal: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for TreeBuildGuard {
    fn drop(&mut self) {
        self.in_flight.lock().remove(&self.key);
        let mut done = self.signal.0.lock();
        *done = true;
        self.signal.1.notify_all();
    }
}

pub enum TreeLookup {
    Hit(Arc<TreeRecord>),
    Lead(TreeBuildGuard),
    Bypass,
}

#[repr(align(64))]
struct TreeCache {
    map: Arc<RwLock<HashMap<TreeKey, Arc<TreeRecord>>>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

#[repr(align(64))]
struct ContentShard {
    lru: RwLock<ContentLru>,
    hits: AtomicU64,
    misses: AtomicU64,
}

struct WatchedRoot {
    path: PathBuf,
    lkey: String,
    lkey_slash: String,
    watcher: Arc<DirWatcher>,
}

fn watched_root(path: PathBuf, watcher: Arc<DirWatcher>) -> WatchedRoot {
    let raw = lru_key(&path);
    let lkey = raw.trim_end_matches('\\').to_string();
    let lkey_slash = format!("{lkey}\\");
    WatchedRoot {
        path,
        lkey,
        lkey_slash,
        watcher,
    }
}

fn lkey_is_under(candidate_lkey: &str, root_clean: &str, root_slash: &str) -> bool {
    !root_clean.is_empty() && (candidate_lkey == root_clean || candidate_lkey.starts_with(root_slash))
}

#[derive(Clone, Debug)]
pub struct CachedFileEntry {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub file_name: String,
    pub ext_lower: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
}

#[allow(dead_code)]
pub struct TreeRecord {
    pub root: PathBuf,
    pub hidden: bool,
    pub no_ignore: bool,
    pub max_depth: Option<usize>,
    pub entries: Arc<Vec<CachedFileEntry>>,
    pub skipped_ignored: usize,
    pub dirty: Arc<AtomicBool>,
    pub watcher_id: u64,
    pub(crate) watcher: Arc<DirWatcher>,
    pub watcher_epoch: u64,
    pub built_at: Instant,
    pub trigram_index: RwLock<Option<Arc<crate::trigram_index::WorkspaceTrigramIndex>>>,
    pub index_building: AtomicBool,
}

impl TreeRecord {
    pub fn get_trigram_index(&self) -> Option<Arc<crate::trigram_index::WorkspaceTrigramIndex>> {
        self.trigram_index.read().clone()
    }

    /// Install a freshly built trigram index ONLY if the watcher's `(id, reset_epoch, mutation_seq)`
    /// and `self.dirty` remain unchanged INSIDE the `trigram_index` write lock (closes the
    /// TOCTOU window against concurrent modifications or replacement watchers).
    pub fn set_trigram_index_if_unchanged(
        &self,
        dw: &DirWatcher,
        pre_reset: u64,
        pre_mut: u64,
        idx: Arc<crate::trigram_index::WorkspaceTrigramIndex>,
    ) -> bool {
        let mut slot = self.trigram_index.write();
        if self.dirty.load(Ordering::Acquire)
            || dw.id != self.watcher_id
            || !dw.is_unchanged(pre_reset, pre_mut)
        {
            return false;
        }
        *slot = Some(idx);
        true
    }
}

#[derive(Hash, PartialEq, Eq, Clone)]
pub struct TreeKey {
    pub root: PathBuf,
    pub hidden: bool,
    pub no_ignore: bool,
    pub max_depth: Option<usize>,
}

struct FileContentEntry {
    size: u64,
    mtime_ns: u128,
    watcher_id: u64,
    content_epoch: u64,
    gen_num: u64,
    is_binary: bool,
    ref_count: AtomicU8,
    bytes: Arc<Vec<u8>>,
}

type PeekedContentEntry = (u64, u64, u64, u128, Arc<Vec<u8>>);

// Without a watcher, equal length and write time do not prove equal bytes.
// Check the bounded cached payload outside the shard lock, including EOF.
fn disk_matches(path: &Path, bytes: &[u8]) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0; 16 * 1024];
    for chunk in bytes.chunks(buf.len()) {
        let part = &mut buf[..chunk.len()];
        if file.read_exact(part).is_err() || part != chunk {
            return false;
        }
    }
    matches!(file.read(&mut buf[..1]), Ok(0))
}

fn entry_cost_bytes(entry: &FileContentEntry) -> usize {
    if entry.is_binary {
        BINARY_SENTINEL_COST_BYTES
    } else {
        entry.bytes.len()
    }
}

struct ContentLru {
    map: HashMap<Arc<str>, FileContentEntry>,
    order: VecDeque<(Arc<str>, u64)>,
    next_gen: u64,
    total_bytes: usize,
    max_bytes: usize,
}

#[allow(dead_code)]
impl ContentLru {
    fn new(max_bytes: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            next_gen: 0,
            total_bytes: 0,
            max_bytes,
        }
    }

    fn touch_entry(entry: &FileContentEntry) {
        let cur = entry.ref_count.load(Ordering::Relaxed);
        if cur < MAX_CLOCK_REF {
            let _ = entry.ref_count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
    }

    fn compact_if_needed(&mut self) {
        if self.order.len() > self.map.len().saturating_mul(2).saturating_add(128) {
            let map = &self.map;
            self.order
                .retain(|(k, g)| map.get(k).is_some_and(|e| e.gen_num == *g));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_entry(
        &mut self,
        key: String,
        size: u64,
        mtime_ns: u128,
        watcher_id: u64,
        content_epoch: u64,
        is_binary: bool,
        bytes: Arc<Vec<u8>>,
    ) {
        let blen = if is_binary {
            BINARY_SENTINEL_COST_BYTES
        } else {
            bytes.len()
        };
        if (!is_binary && blen > MAX_SINGLE_CACHED_FILE_BYTES) || blen > self.max_bytes {
            self.remove(&key);
            return;
        }
        if let Some(existing) = self.map.get_mut(key.as_str()) {
            let new_total = self
                .total_bytes
                .saturating_sub(entry_cost_bytes(existing))
                .saturating_add(blen);
            if new_total <= self.max_bytes {
                existing.size = size;
                existing.mtime_ns = mtime_ns;
                existing.watcher_id = watcher_id;
                existing.content_epoch = content_epoch;
                existing.is_binary = is_binary;
                let rc = existing.ref_count.get_mut();
                *rc = (*rc).saturating_add(1).min(MAX_CLOCK_REF);
                existing.bytes = bytes;
                self.total_bytes = new_total;
                return;
            }
        }
        if let Some(old) = self.map.remove(key.as_str()) {
            self.total_bytes = self.total_bytes.saturating_sub(entry_cost_bytes(&old));
        }
        // Saturating CLOCK (usage count up to MAX_CLOCK_REF): resists multi-cache-size cold scans
        // while allowing formerly hot entries to decay cleanly when idle.
        let mut spins = 0usize;
        let max_spins = self
            .order
            .len()
            .saturating_mul(MAX_CLOCK_REF as usize + 1)
            .saturating_add(4);
        while self.total_bytes.saturating_add(blen) > self.max_bytes {
            if spins >= max_spins {
                break;
            }
            spins += 1;
            let Some((evict_key, evict_gen)) = self.order.pop_front() else {
                break;
            };
            enum Decision {
                Stale,
                Decay,
                Evict,
            }
            let decision = match self.map.get_mut(&evict_key) {
                Some(e) if e.gen_num == evict_gen => {
                    let rc = e.ref_count.get_mut();
                    if *rc > 0 {
                        *rc -= 1;
                        Decision::Decay
                    } else {
                        Decision::Evict
                    }
                }
                _ => Decision::Stale,
            };
            match decision {
                Decision::Decay => {
                    self.order.push_back((evict_key, evict_gen));
                }
                Decision::Evict => {
                    if let Some(removed) = self.map.remove(&evict_key) {
                        self.total_bytes =
                            self.total_bytes.saturating_sub(entry_cost_bytes(&removed));
                    }
                }
                Decision::Stale => {}
            }
        }
        if self.total_bytes.saturating_add(blen) > self.max_bytes {
            return;
        }
        self.next_gen = self.next_gen.wrapping_add(1);
        let gen_num = self.next_gen;
        let key_arc: Arc<str> = Arc::from(key);
        self.total_bytes = self.total_bytes.saturating_add(blen);
        self.order.push_back((key_arc.clone(), gen_num));
        self.map.insert(
            key_arc,
            FileContentEntry {
                size,
                mtime_ns,
                watcher_id,
                content_epoch,
                gen_num,
                is_binary,
                ref_count: AtomicU8::new(0),
                bytes,
            },
        );
        self.compact_if_needed();
    }

    #[allow(clippy::too_many_arguments)]
    fn insert(
        &mut self,
        key: String,
        size: u64,
        mtime_ns: u128,
        watcher_id: u64,
        content_epoch: u64,
        bytes: Arc<Vec<u8>>,
    ) {
        self.insert_entry(key, size, mtime_ns, watcher_id, content_epoch, false, bytes);
    }

    fn insert_binary(
        &mut self,
        key: String,
        size: u64,
        mtime_ns: u128,
        watcher_id: u64,
        content_epoch: u64,
    ) {
        self.insert_entry(
            key,
            size,
            mtime_ns,
            watcher_id,
            content_epoch,
            true,
            empty_bytes(),
        );
    }

    fn get_if_matching(&self, key: &str, size: u64, mtime_ns: u128) -> Option<Arc<Vec<u8>>> {
        let hit = self.map.get(key)?;
        if !hit.is_binary && hit.size == size && hit.mtime_ns == mtime_ns {
            Self::touch_entry(hit);
            Some(hit.bytes.clone())
        } else {
            None
        }
    }

    /// Never serves unwatched entries (`watcher_id == 0`) or binary sentinels.
    fn get_unchecked(&self, key: &str) -> Option<Arc<Vec<u8>>> {
        let hit = self.map.get(key)?;
        if hit.watcher_id == 0 || hit.is_binary {
            return None;
        }
        Self::touch_entry(hit);
        Some(hit.bytes.clone())
    }

    fn get_checked_watched(
        &self,
        key: &str,
        watcher_id: u64,
        content_epoch: u64,
    ) -> Option<Arc<Vec<u8>>> {
        if watcher_id == 0 {
            return None;
        }
        let hit = self.map.get(key)?;
        if !hit.is_binary && hit.watcher_id == watcher_id && hit.content_epoch == content_epoch {
            Self::touch_entry(hit);
            Some(hit.bytes.clone())
        } else {
            None
        }
    }

    fn get_search_checked_watched(
        &self,
        key: &str,
        watcher_id: u64,
        content_epoch: u64,
    ) -> Option<SearchReadResult> {
        if watcher_id == 0 {
            return None;
        }
        let hit = self.map.get(key)?;
        if hit.watcher_id == watcher_id && hit.content_epoch == content_epoch {
            Self::touch_entry(hit);
            if hit.is_binary {
                Some(SearchReadResult::SkipBinary)
            } else {
                Some(SearchReadResult::Bytes(hit.bytes.clone()))
            }
        } else {
            None
        }
    }

    fn peek_entry(&self, key: &str) -> Option<PeekedContentEntry> {
        let hit = self.map.get(key)?;
        if hit.is_binary {
            return None;
        }
        Some((
            hit.watcher_id,
            hit.content_epoch,
            hit.size,
            hit.mtime_ns,
            hit.bytes.clone(),
        ))
    }

    fn contains_key(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    fn mark_referenced(&self, key: &str) {
        if let Some(hit) = self.map.get(key) {
            Self::touch_entry(hit);
        }
    }

    fn remove(&mut self, key: &str) {
        if let Some(removed) = self.map.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(entry_cost_bytes(&removed));
            self.compact_if_needed();
        }
    }

    fn remove_under(&mut self, prefix: &str) {
        if self.map.is_empty() {
            return;
        }
        let clean = prefix.trim_end_matches('\\');
        if clean.is_empty() {
            return;
        }
        let slash_prefix = format!("{clean}\\");
        let mut removed_bytes = 0usize;
        let mut removed_any = false;
        self.map.retain(|k, entry| {
            let matches = k.as_ref() == clean || k.starts_with(&slash_prefix);
            if matches {
                removed_bytes = removed_bytes.saturating_add(entry_cost_bytes(entry));
                removed_any = true;
            }
            !matches
        });
        if removed_any {
            self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
            self.compact_if_needed();
        }
    }

    fn apply_invalidation_batch(&mut self, files: &[&str], prefixes: &[String]) {
        let mut removed_any = false;
        for &f in files {
            if let Some(removed) = self.map.remove(f) {
                self.total_bytes = self.total_bytes.saturating_sub(entry_cost_bytes(&removed));
                removed_any = true;
            }
        }
        if !prefixes.is_empty() && !self.map.is_empty() {
            let norm_prefixes: Vec<(&str, String)> = prefixes
                .iter()
                .filter_map(|p| {
                    let clean = p.trim_end_matches('\\');
                    if clean.is_empty() {
                        None
                    } else {
                        Some((clean, format!("{clean}\\")))
                    }
                })
                .collect();
            if !norm_prefixes.is_empty() {
                let mut removed_bytes = 0usize;
                self.map.retain(|k, entry| {
                    let key = k.as_ref();
                    let matches = norm_prefixes
                        .iter()
                        .any(|(clean, slash)| key == *clean || key.starts_with(slash));
                    if matches {
                        removed_bytes = removed_bytes.saturating_add(entry_cost_bytes(entry));
                        removed_any = true;
                    }
                    !matches
                });
                self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
            }
        }
        if removed_any {
            self.compact_if_needed();
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.total_bytes = 0;
    }
}

static NEXT_WATCHER_ID: AtomicU64 = AtomicU64::new(1);

// A directory handle follows a rename. Compare its identity with a fresh open
// of the requested name, including when a parent or a junction was replaced.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirectoryId(pub u64, pub u128);

impl DirectoryId {
    fn from_handle(handle: HANDLE) -> Option<Self> {
        use windows_sys::Win32::Storage::FileSystem::{FileIdInfo, FILE_ID_INFO};
        let mut info = FILE_ID_INFO::default();
        // SAFETY: the handle stays open and the output matches FileIdInfo.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                std::ptr::from_mut(&mut info).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        };
        let id = u128::from_le_bytes(info.FileId.Identifier);
        (ok != 0 && id != 0).then_some(Self(info.VolumeSerialNumber, id))
    }

    pub(crate) fn at(path: &Path) -> Option<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .ok()?;
        Self::from_handle(file.as_raw_handle())
    }
}

/// A question to the watcher thread: "have you seen every change that is already finished?"
///
/// Windows signals a finished `ReadDirectoryChangesW` from an APC on the thread that issued it, so
/// until that thread is scheduled the event still looks idle although a file has changed. An
/// answer proves that the thread ran after the question, and with it every earlier APC.
struct Ping {
    event: OwnedHandle,
    asked: AtomicU64,
    answered: AtomicU64,
}

impl Ping {
    fn ask(&self) -> u64 {
        let ticket = self.asked.fetch_add(1, Ordering::AcqRel) + 1;
        signal_event(&self.event);
        ticket
    }

    fn is_answered(&self, ticket: u64) -> bool {
        self.answered.load(Ordering::Acquire) >= ticket
    }

    /// Watcher thread only. Leaves the question open while a change waits to be handled.
    fn answer_unless_changed(&self, io_event: HANDLE) {
        // SAFETY: both handles stay open for as long as the watcher thread runs.
        unsafe { ResetEvent(self.event.raw()) };
        let ticket = self.asked.load(Ordering::Acquire);
        // The first wait gives an APC that has just been queued the chance to run.
        let idle = (0..2).all(|_| unsafe { WaitForSingleObject(io_event, 0) } == WAIT_TIMEOUT);
        if idle {
            self.answered.fetch_max(ticket, Ordering::AcqRel);
        } else {
            signal_event(&self.event);
        }
    }
}

pub struct DirWatcher {
    root: PathBuf,
    directory_id: Option<DirectoryId>,
    io_event: Option<Arc<OwnedHandle>>,
    ping: Option<Arc<Ping>>,
    rearming: Arc<AtomicBool>,
    pub(crate) id: u64,
    active: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    pub(crate) tree_epoch: Arc<AtomicU64>,
    pub(crate) reset_epoch: Arc<AtomicU64>,
    pub(crate) mutation_seq: Arc<AtomicU64>,
    /// Bumped by the watcher thread AFTER its invalidation batch has removed stale keys.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) settled_seq: Arc<AtomicU64>,
    stop_event: Option<Arc<OwnedHandle>>,
    thread_handle: Mutex<Option<thread::JoinHandle<()>>>,
}

impl DirWatcher {
    pub(crate) fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire) && !self.stop.load(Ordering::Acquire)
    }

    // The manual-reset event stays signalled from kernel completion through
    // invalidation. Cover the brief reset/reissue interval as well.
    fn pending(&self) -> bool {
        self.rearming.load(Ordering::Acquire)
            || self.io_event.as_ref().is_none_or(|event| {
                // SAFETY: the Arc keeps the manual-reset event open.
                unsafe { WaitForSingleObject(event.raw(), 0) != WAIT_TIMEOUT }
            })
            || self.rearming.load(Ordering::Acquire)
    }

    /// Whether the watcher has ended or its folder was replaced. A busy one is not gone.
    fn is_gone(&self) -> bool {
        !self.is_active() || !self.matches_root(&self.root)
    }

    /// Whether the cache under this folder can be trusted now. `false` from a busy watcher means
    /// "read the disk this time"; it stays in place.
    fn current(&self) -> bool {
        if !self.is_active() {
            return false;
        }
        if self.matches_root(&self.root) {
            let Some(ping) = &self.ping else {
                return false;
            };
            let ticket = ping.ask();
            // Let a small edit settle without throwing away sibling hits.
            // A backlogged watcher must never hold up a search indefinitely.
            let deadline = Instant::now() + Duration::from_millis(5);
            while !ping.is_answered(ticket) || self.pending() {
                if Instant::now() >= deadline || !self.is_active() {
                    return false;
                }
                thread::yield_now();
            }
            return self.is_active();
        }
        // Retire immediately. WatcherExitGuard clears the bytes, and
        // ensure_watcher reaps this thread and its trees on the next walk.
        self.stop();
        false
    }

    pub(crate) fn matches_root(&self, path: &Path) -> bool {
        self.directory_id.is_some() && self.directory_id == DirectoryId::at(path)
    }

    pub(crate) fn snapshot_epochs(&self) -> (u64, u64) {
        let mut_seq = self.mutation_seq.load(Ordering::Acquire);
        let reset_ep = self.reset_epoch.load(Ordering::Acquire);
        (reset_ep, mut_seq)
    }

    pub(crate) fn is_unchanged(&self, pre_reset: u64, pre_mut: u64) -> bool {
        self.is_active()
            && self.reset_epoch.load(Ordering::Acquire) == pre_reset
            && self.mutation_seq.load(Ordering::Acquire) == pre_mut
    }

    fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(evt) = &self.stop_event {
            signal_event(evt);
        }
    }

    /// Ends the watcher. One that is stuck ends by itself later, so that no request waits for it;
    /// all it still does is to drop bytes from the cache.
    fn stop_and_join(&self) {
        self.stop();
        let handle = self.thread_handle.lock().take();
        if let Some(h) = handle {
            if h.thread().id() == thread::current().id() {
                return;
            }
            // SAFETY: the handle is open for as long as `h` lives.
            let ended = unsafe { WaitForSingleObject(h.as_raw_handle() as HANDLE, 50) };
            if ended != WAIT_TIMEOUT {
                let _ = h.join();
            }
        }
    }
}

impl Drop for DirWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct WorkspaceCache {
    enabled: AtomicBool,
    trees: TreeCache,
    in_flight_trees: Arc<Mutex<InFlightTreeMap>>,
    watchers: RwLock<VecDeque<WatchedRoot>>,
    contents: Arc<[ContentShard; CACHE_SHARD_COUNT]>,
    pending_index_writes: Mutex<Vec<thread::JoinHandle<()>>>,
    /// Memoized per-directory case-sensitivity check (`dir` or any ancestor has
    /// `FILE_CS_FLAG_CASE_SENSITIVE_DIR`), preventing lowercased cache keys from conflating
    /// case-distinct files or sibling roots on case-sensitive NTFS directories.
    cs_ancestors: RwLock<HashMap<PathBuf, bool>>,
    /// Last seen signature of the ignore files above each walked root (they are not watched).
    outside_ignore_sigs: Mutex<HashMap<PathBuf, u64>>,
}

static WORKSPACE_CACHE: OnceLock<WorkspaceCache> = OnceLock::new();

pub fn global() -> &'static WorkspaceCache {
    WORKSPACE_CACHE.get_or_init(|| {
        let disabled = std::env::var("FASTSH_NO_CACHE")
            .ok()
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);
        WorkspaceCache::with_capacity(!disabled, MAX_CACHE_CONTENT_BYTES)
    })
}

fn fnv1a_mixed(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 31;
    h
}

fn content_shard_index(key: &str) -> usize {
    (fnv1a_mixed(key.as_bytes()) as usize) & (CACHE_SHARD_COUNT - 1)
}

thread_local! { static LRU_KEY_SCRATCH: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) }; }
fn lru_key_into(p: &Path, buf: &mut String) {
    buf.clear();
    let s = p.to_string_lossy();
    let (prefix, raw) = if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        ("\\\\", unc)
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        ("", stripped)
    } else if let Some(unc) = s.strip_prefix(r"\\").or_else(|| s.strip_prefix("//")) {
        ("\\\\", unc)
    } else if let Some(rooted) = s.strip_prefix('\\').or_else(|| s.strip_prefix('/')) {
        ("\\", rooted)
    } else {
        ("", s.as_ref())
    };
    buf.push_str(prefix);
    let mut first = true;
    for seg in raw.split(['\\', '/']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !first {
            buf.push('\\');
        }
        first = false;
        buf.extend(seg.chars().map(|c| c.to_ascii_lowercase()));
    }
    if prefix.is_empty() && buf.len() == 2 && buf.as_bytes()[1] == b':' {
        buf.push('\\');
    }
}
pub(crate) fn lru_key(p: &Path) -> String { let mut buf = String::new(); lru_key_into(p, &mut buf); buf }
fn with_lru_key<T>(p: &Path, f: impl FnOnce(&str) -> T) -> T {
    LRU_KEY_SCRATCH.with(|c| { let mut b = c.borrow_mut(); lru_key_into(p, &mut b); f(&b) })
}

fn clean_win_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        let norm = format!(r"\\{unc}").replace('/', "\\");
        if norm.encode_utf16().count() > 240 {
            PathBuf::from(s.replace('/', "\\"))
        } else {
            PathBuf::from(norm)
        }
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        let norm = stripped.replace('/', "\\");
        if norm.encode_utf16().count() > 240 {
            PathBuf::from(s.replace('/', "\\"))
        } else {
            PathBuf::from(norm)
        }
    } else {
        PathBuf::from(s.replace('/', "\\"))
    }
}

fn normalize_lexical_join(base: &Path, tail: &[OsString]) -> PathBuf {
    let mut out = clean_win_path(base);
    for seg in tail {
        let s = seg.to_string_lossy();
        if s == "." || s.is_empty() {
            continue;
        }
        if s == ".." {
            out.pop();
        } else {
            out.push(seg);
        }
    }
    clean_win_path(&out)
}

/// True when `path` is a repository's `.git/info/exclude` file (ASCII case-insensitive, as
/// NTFS names are). Its patterns decide which files an ignore-aware walk returns, exactly like
/// a `.gitignore`, so an in-place edit must drop the cached directory trees too.
pub(crate) fn is_git_info_exclude(path: &Path) -> bool {
    let named = |p: Option<&Path>, want: &str| {
        p.and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(want))
    };
    let info_dir = path.parent();
    named(Some(path), "exclude")
        && named(info_dir, "info")
        && named(info_dir.and_then(Path::parent), ".git")
}

fn canonical_key(p: &Path) -> PathBuf {
    if let Ok(clean) = crate::shell::canonicalize_clean(p) {
        return clean_win_path(&clean);
    }
    // Walk up to nearest existing ancestor so post-unlink / short-name paths resolve canonically.
    let abs = if p.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    } else {
        p.to_path_buf()
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut cur: &Path = &normalized;
    let mut missing_tail: Vec<OsString> = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            missing_tail.push(name.to_os_string());
        } else {
            break;
        }
        if let Ok(clean_anc) = crate::shell::canonicalize_clean(parent) {
            missing_tail.reverse();
            return normalize_lexical_join(&clean_anc, &missing_tail);
        }
        cur = parent;
    }
    clean_win_path(&normalized)
}

fn is_symlink_or_reparse(p: &Path) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    match fs::symlink_metadata(p) {
        Ok(m) => {
            m.file_type().is_symlink() || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        }
        Err(_) => false,
    }
}

fn paths_ci_prefix(candidate: &Path, root: &Path) -> bool {
    let c = candidate.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let r = root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if c == r {
        return true;
    }
    c.starts_with(&format!("{r}\\"))
}

pub(crate) fn paths_equal_raw(a: &Path, b: &Path) -> bool {
    lru_key(a).trim_end_matches('\\') == lru_key(b).trim_end_matches('\\')
}

pub(crate) fn metadata_sig(meta: &fs::Metadata) -> (u64, u128) {
    let size = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    (size, mtime_ns)
}

const WINDOWS_TO_UNIX_EPOCH_100NS: i64 = 116_444_736_000_000_000;

pub(crate) fn filetime_to_unix_ns(ft_100ns: i64) -> u128 {
    let delta = ft_100ns.saturating_sub(WINDOWS_TO_UNIX_EPOCH_100NS);
    if delta <= 0 {
        0
    } else {
        (delta as u128).saturating_mul(100)
    }
}

pub(crate) fn now_unix_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Returns the NTFS link count (`nNumberOfLinks`) for an already-open file handle (zero extra
/// opens). Multiply-linked files (`> 1`) can be mutated through external hard links without
/// updating this directory entry's cached metadata, so we exclude them from `.fidx`/content caching.
pub(crate) fn file_link_count(file: &fs::File) -> u32 {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok != 0 {
        info.nNumberOfLinks
    } else {
        // Conservative fallback if query fails: treat as multiply linked so we never serve stale data.
        2
    }
}

/// Win32 `winnt.h` flag for `FILE_CASE_SENSITIVE_INFO.Flags`.
const FILE_CS_FLAG_CASE_SENSITIVE_DIR: u32 = 0x0000_0001;

/// Checks `FILE_CS_FLAG_CASE_SENSITIVE_DIR` on an already-open directory handle (0 extra opens).
fn handle_is_case_sensitive(handle: HANDLE) -> bool {
    let mut flags: u32 = 0;
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileCaseSensitiveInfo,
            std::ptr::addr_of_mut!(flags).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    ok != 0 && (flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR) != 0
}

/// Queries whether `dir` has NTFS per-directory case sensitivity enabled.
pub(crate) fn is_dir_case_sensitive(dir: &Path) -> bool {
    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return false;
    }
    let handle = OwnedHandle(raw);
    handle_is_case_sensitive(handle.0)
}

/// Walks `dir` and its ancestors fresh to detect whether any component is case-sensitive.
fn dir_or_ancestor_case_sensitive_fresh(dir: &Path) -> bool {
    let mut cur: Option<&Path> = Some(dir);
    while let Some(d) = cur {
        if d.as_os_str().is_empty() {
            break;
        }
        if is_dir_case_sensitive(d) {
            return true;
        }
        cur = d.parent();
    }
    false
}

type DirEntryMetaCell = Arc<OnceLock<HashMap<OsString, (i64, u64)>>>;

/// Walk-scoped 16-shard cache of Windows NTFS `(ChangeTime, FileId)` populated via
/// `GetFileInformationByHandleEx(FileIdBothDirectoryInfo)`. Each directory uses a dedicated
/// `OnceLock` cell so I/O executes outside the shard lock and strictly AT MOST ONCE across all
/// parallel walker threads. Also records if any visited directory has case sensitivity enabled.
pub(crate) struct SharedDirMetaCache {
    walk_root: PathBuf,
    shards: [RwLock<HashMap<PathBuf, DirEntryMetaCell>>; 16],
    checked_ancestors: [RwLock<std::collections::HashSet<PathBuf>>; 16],
    saw_case_sensitive: AtomicBool,
}

impl SharedDirMetaCache {
    pub(crate) fn new(walk_root: &Path) -> Self {
        Self {
            walk_root: walk_root.to_path_buf(),
            shards: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            checked_ancestors: std::array::from_fn(|_| RwLock::new(std::collections::HashSet::new())),
            saw_case_sensitive: AtomicBool::new(false),
        }
    }

    #[inline]
    fn shard_for(dir: &Path) -> usize {
        (fnv1a_mixed(dir.as_os_str().as_encoded_bytes()) as usize) & 15
    }

    pub(crate) fn saw_case_sensitive(&self) -> bool {
        self.saw_case_sensitive.load(Ordering::Acquire)
    }

    /// Verify every intervening ancestor directory between `parent` and `self.walk_root` at most
    /// once per walk so a case-sensitive intermediate dir (e.g. `s/` above insensitive `s/A` & `s/a`)
    /// is never missed even when `s/` itself contains no direct regular files.
    fn check_intervening_ancestors(&self, parent: &Path) {
        let mut cur = parent.parent();
        while let Some(anc) = cur {
            if anc.as_os_str().is_empty() || anc == self.walk_root.as_path() {
                break;
            }
            if self.saw_case_sensitive.load(Ordering::Acquire) {
                break;
            }
            let sidx = Self::shard_for(anc);
            // If `anc` is already registered in `shards`, its own `get_or_init` checks both
            // `anc` and all ancestors above `anc` before the walk scope joins.
            if self.shards[sidx].read().contains_key(anc)
                || self.checked_ancestors[sidx].read().contains(anc)
            {
                break;
            }
            let inserted = self.checked_ancestors[sidx].write().insert(anc.to_path_buf());
            if inserted && is_dir_case_sensitive(anc) {
                self.saw_case_sensitive.store(true, Ordering::Release);
                break;
            }
            cur = anc.parent();
        }
    }

    fn get_or_load(
        &self,
        parent: &Path,
        buf: &mut Vec<u64>,
        wide_dir: &mut Vec<u16>,
        wide_name: &mut Vec<u16>,
    ) -> DirEntryMetaCell {
        let shard = &self.shards[Self::shard_for(parent)];
        let existing = shard.read().get(parent).cloned();
        let cell = if let Some(c) = existing {
            c
        } else {
            let mut w = shard.write();
            Arc::clone(
                w.entry(parent.to_path_buf())
                    .or_insert_with(|| Arc::new(OnceLock::new())),
            )
        };
        // Initialize strictly once, outside all shard locks.
        cell.get_or_init(|| {
            if buf.is_empty() {
                // 16 KiB reusable L1-cache-resident aligned buffer (allocated once per worker).
                *buf = vec![0u64; 2048];
            }
            let mut map = HashMap::new();
            let is_cs = query_dir_change_times_into(parent, buf, wide_dir, wide_name, &mut map);
            if is_cs {
                self.saw_case_sensitive.store(true, Ordering::Release);
            } else {
                self.check_intervening_ancestors(parent);
            }
            map
        });
        cell
    }
}

/// Per-worker handle into a `SharedDirMetaCache` with a lock-free 1-slot `last_dir` fast path
/// plus reusable scratch buffers (zero heap allocations on consecutive files in the same folder).
pub(crate) struct DirMetaCache<'a> {
    shared: &'a SharedDirMetaCache,
    last_dir: PathBuf,
    last_cell: Option<DirEntryMetaCell>,
    buf: Vec<u64>,
    wide_dir: Vec<u16>,
    wide_name: Vec<u16>,
}

impl<'a> DirMetaCache<'a> {
    pub(crate) fn new(shared: &'a SharedDirMetaCache) -> Self {
        Self {
            shared,
            last_dir: PathBuf::new(),
            last_cell: None,
            buf: Vec::new(),
            wide_dir: Vec::new(),
            wide_name: Vec::new(),
        }
    }

    pub(crate) fn lookup(&mut self, path: &Path) -> (i64, u64) {
        let Some(parent) = path.parent() else {
            return (0, 0);
        };
        let Some(fname) = path.file_name() else {
            return (0, 0);
        };
        if self.last_cell.is_none() || self.last_dir.as_path() != parent {
            let cell = self.shared.get_or_load(
                parent,
                &mut self.buf,
                &mut self.wide_dir,
                &mut self.wide_name,
            );
            self.last_dir.clear();
            self.last_dir.push(parent);
            self.last_cell = Some(cell);
        }
        self.last_cell
            .as_ref()
            .and_then(|c| c.get())
            .and_then(|m| m.get(fname).copied())
            .unwrap_or((0, 0))
    }
}

/// Populates `out` with `(ChangeTime, FileId)` for all regular non-reparse files in `dir`,
/// and returns `true` iff `dir` has `FILE_CS_FLAG_CASE_SENSITIVE_DIR` enabled.
fn query_dir_change_times_into(
    dir: &Path,
    buf: &mut [u64],
    wide_dir: &mut Vec<u16>,
    wide_name: &mut Vec<u16>,
    out: &mut HashMap<OsString, (i64, u64)>,
) -> bool {
    wide_dir.clear();
    wide_dir.extend(dir.as_os_str().encode_wide());
    wide_dir.push(0);
    let raw = unsafe {
        CreateFileW(
            wide_dir.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return false;
    }
    let handle = OwnedHandle(raw);
    let is_cs = handle_is_case_sensitive(handle.0);
    let buf_bytes_len = std::mem::size_of_val(buf);
    let name_field_off = std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
    let mut info_class = FileIdBothDirectoryRestartInfo;
    loop {
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle.0,
                info_class,
                buf.as_mut_ptr().cast(),
                buf_bytes_len as u32,
            )
        };
        if ok == 0 {
            break;
        }
        info_class = FileIdBothDirectoryInfo;
        let base = buf.as_ptr().cast::<u8>();
        let mut off = 0usize;
        loop {
            if off + std::mem::size_of::<FILE_ID_BOTH_DIR_INFO>() > buf_bytes_len {
                break;
            }
            let info =
                unsafe { std::ptr::read_unaligned(base.add(off).cast::<FILE_ID_BOTH_DIR_INFO>()) };
            // Only regular non-reparse files are ever queried for disk-index reuse.
            if (info.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
                == 0
            {
                let name_bytes = info.FileNameLength as usize;
                let name_start = off + name_field_off;
                if (name_bytes & 1) != 0
                    || name_start
                        .checked_add(name_bytes)
                        .is_none_or(|end| end > buf_bytes_len)
                {
                    break;
                }
                let u16_len = name_bytes / 2;
                wide_name.clear();
                wide_name.reserve(u16_len);
                let name_ptr = unsafe { base.add(name_start) };
                for i in 0..u16_len {
                    let lo = unsafe { *name_ptr.add(i * 2) };
                    let hi = unsafe { *name_ptr.add(i * 2 + 1) };
                    wide_name.push(u16::from_le_bytes([lo, hi]));
                }
                out.insert(
                    OsString::from_wide(wide_name),
                    (info.ChangeTime, info.FileId as u64),
                );
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            let Some(next) = off.checked_add(info.NextEntryOffset as usize) else {
                break;
            };
            if next <= off {
                break;
            }
            off = next;
        }
    }
    is_cs
}

impl WorkspaceCache {
    fn with_capacity(enabled: bool, max_content_bytes: usize) -> Self {
        let per_shard_bytes = if max_content_bytes == 0 {
            0
        } else {
            (max_content_bytes / CACHE_SHARD_COUNT).max(1)
        };
        Self {
            enabled: AtomicBool::new(enabled),
            trees: TreeCache {
                map: Arc::new(RwLock::new(HashMap::new())),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
            },
            in_flight_trees: Arc::new(Mutex::new(HashMap::new())),
            watchers: RwLock::new(VecDeque::new()),
            contents: Arc::new(std::array::from_fn(|_| ContentShard {
                lru: RwLock::new(ContentLru::new(per_shard_bytes)),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
            })),
            pending_index_writes: Mutex::new(Vec::new()),
            cs_ancestors: RwLock::new(HashMap::new()),
            outside_ignore_sigs: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if `dir` or any of its ancestors has `FILE_CS_FLAG_CASE_SENSITIVE_DIR`.
    /// Memoized per directory in `self.cs_ancestors` (bounded at 4096 entries).
    pub(crate) fn dir_or_ancestor_case_sensitive(&self, dir: &Path) -> bool {
        if dir.as_os_str().is_empty() {
            return false;
        }
        if let Some(&cached) = self.cs_ancestors.read().get(dir) {
            return cached;
        }
        let mut chain: Vec<&Path> = Vec::new();
        let mut cur: Option<&Path> = Some(dir);
        let mut result = false;
        while let Some(d) = cur {
            if d.as_os_str().is_empty() {
                break;
            }
            if let Some(&cached) = self.cs_ancestors.read().get(d) {
                result = cached;
                break;
            }
            chain.push(d);
            if is_dir_case_sensitive(d) {
                result = true;
                break;
            }
            cur = d.parent();
        }
        let mut w = self.cs_ancestors.write();
        if w.len() >= 4096 {
            w.clear();
        }
        if result {
            for d in chain {
                w.insert(d.to_path_buf(), true);
            }
        } else {
            for d in chain {
                w.insert(d.to_path_buf(), false);
            }
        }
        result
    }

    pub(crate) fn path_has_case_sensitive_component(&self, path: &Path) -> bool {
        match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => self.dir_or_ancestor_case_sensitive(p),
            _ => false,
        }
    }

    fn content_shard(&self, key: &str) -> &ContentShard {
        &self.contents[content_shard_index(key)]
    }

    fn remove_content_key(&self, key: &str) {
        self.content_shard(key).lru.write().remove(key);
    }

    fn remove_content_key_if_present(&self, key: &str) {
        let shard = self.content_shard(key);
        if shard.lru.read().contains_key(key) {
            shard.lru.write().remove(key);
        }
    }

    fn remove_content_under(&self, prefix: &str) {
        remove_content_under_shards(&self.contents, prefix);
    }

    #[cfg(test)]
    fn get_unchecked_for_test(&self, key: &str) -> Option<Arc<Vec<u8>>> {
        self.content_shard(key).lru.read().get_unchecked(key)
    }

    #[cfg(test)]
    fn contains_cached_path(&self, path: &Path) -> bool {
        with_lru_key(path, |k| self.content_shard(k).lru.read().contains_key(k))
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    pub fn set_enabled(&self, val: bool) {
        self.enabled.store(val, Ordering::Relaxed);
        if !val {
            self.clear_all();
        }
    }

    #[allow(dead_code)]
    pub fn clear_all(&self) {
        self.trees.map.write().clear();
        let stopped: Vec<Arc<DirWatcher>> = {
            let mut w = self.watchers.write();
            w.drain(..).map(|wr| wr.watcher).collect()
        };
        for dw in stopped {
            dw.stop_and_join();
        }
        for shard in self.contents.iter() {
            shard.lru.write().clear();
        }
        self.cs_ancestors.write().clear();
    }

    /// Evict `path` from content cache AND mark it dirty across every live `TreeRecord` trigram
    /// index (used when a previously-cached file is later found to have `nNumberOfLinks > 1`).
    pub(crate) fn evict_cached_file(&self, path: &Path) {
        let raw_k = lru_key(path);
        self.remove_content_key_if_present(&raw_k);
        let canon = canonical_key(path);
        let canon_k = lru_key(&canon);
        let mut keys = vec![raw_k];
        if canon_k != keys[0] {
            self.remove_content_key_if_present(&canon_k);
            keys.push(canon_k);
        }
        mark_trees_dirty_for_keys(&self.trees.map, &keys);
    }

    #[allow(dead_code)]
    pub fn unwatch_root(&self, root: &Path) {
        let key_root = canonical_key(root);
        let root_lkey = lru_key(&key_root);
        let root_clean = root_lkey.trim_end_matches('\\');
        let root_slash = format!("{root_clean}\\");
        let stopped: Vec<(Arc<DirWatcher>, u64, String)> = {
            let mut w = self.watchers.write();
            let mut kept = VecDeque::new();
            let mut to_stop = Vec::new();
            while let Some(wr) = w.pop_front() {
                if lkey_is_under(&wr.lkey, root_clean, &root_slash)
                    || lkey_is_under(root_clean, &wr.lkey, &wr.lkey_slash)
                {
                    let wid = wr.watcher.id;
                    to_stop.push((wr.watcher, wid, wr.lkey));
                } else {
                    kept.push_back(wr);
                }
            }
            *w = kept;
            to_stop
        };
        // Evict every tree at/below `root` AND every tree owned by any stopped ancestor/descendant watcher.
        {
            let mut trees = self.trees.map.write();
            trees.retain(|k, rec| {
                !paths_ci_prefix(&k.root, &key_root)
                    && !stopped.iter().any(|(_, wid, _)| *wid == rec.watcher_id)
            });
        }
        self.cs_ancestors.write().clear();
        // Stop and join watcher threads outside all cache locks to avoid deadlocks.
        for (dw, _, stopped_lkey) in stopped {
            dw.stop_and_join();
            self.remove_content_under(&stopped_lkey);
        }
        self.remove_content_under(&root_lkey);
        let raw_key = lru_key(root);
        if raw_key != root_lkey {
            self.remove_content_under(&raw_key);
        }
    }

    pub fn invalidate_file_mutation(&self, path: &Path, created_or_deleted: bool) {
        if !self.is_enabled() {
            return;
        }
        let canon = canonical_key(path);
        let raw_k = lru_key(path);
        let canon_k = lru_key(&canon);
        let name = canon
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if created_or_deleted
            || name == ".gitignore"
            || name == ".ignore"
            || is_git_info_exclude(&canon)
            || canon.is_dir()
        {
            // `invalidate_tree` bumps `mutation_seq` BEFORE removing content entries.
            self.invalidate_tree(&canon);
            if canon_k != raw_k {
                self.remove_content_key(&raw_k);
            }
        } else {
            // Bump `mutation_seq` BEFORE removing keys so any concurrent reader that
            // snapshotted `(pre_reset, pre_mut)` before the disk write sees `mutation_seq`
            // changed and cannot re-insert stale bytes under the still-valid `reset_epoch`.
            let canon_clean = canon_k.trim_end_matches('\\');
            {
                let watchers = self.watchers.read();
                for wr in watchers.iter() {
                    if lkey_is_under(canon_clean, &wr.lkey, &wr.lkey_slash) {
                        wr.watcher.mutation_seq.fetch_add(1, Ordering::AcqRel);
                    }
                }
            }
            self.remove_content_key(&raw_k);
            if canon_k != raw_k {
                self.remove_content_key(&canon_k);
            }
            let keys_to_dirty = if canon_k != raw_k {
                vec![raw_k, canon_k]
            } else {
                vec![raw_k]
            };
            mark_trees_dirty_for_keys(&self.trees.map, &keys_to_dirty);
        }
    }

    pub fn invalidate_tree(&self, path: &Path) {
        if !self.is_enabled() {
            return;
        }
        let canon = canonical_key(path);
        let canon_k = lru_key(&canon);
        let canon_clean = canon_k.trim_end_matches('\\');
        let canon_slash = format!("{canon_clean}\\");
        {
            let watchers = self.watchers.read();
            for wr in watchers.iter() {
                if lkey_is_under(canon_clean, &wr.lkey, &wr.lkey_slash)
                    || lkey_is_under(&wr.lkey, canon_clean, &canon_slash)
                {
                    wr.watcher.tree_epoch.fetch_add(1, Ordering::AcqRel);
                    wr.watcher.mutation_seq.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
        {
            let trees = self.trees.map.read();
            for (k, rec) in trees.iter() {
                if paths_ci_prefix(&canon, &k.root) || paths_ci_prefix(&k.root, &canon) {
                    rec.dirty.store(true, Ordering::Release);
                }
            }
        }
        let raw_k = lru_key(path);
        self.remove_content_under(&raw_k);
        if canon_k != raw_k {
            self.remove_content_under(&canon_k);
        }
    }

    /// Drops what is cached for `root` when the ignore files above it changed since the last
    /// walk. Bumping the epoch also stops a walk already running under the old rules from
    /// publishing its tree.
    pub fn sync_outside_ignore_rules(&self, root: &Path, signature: u64) {
        const MAX_ROOTS: usize = 256;
        let mut seen = self.outside_ignore_sigs.lock();
        if seen.get(root) != Some(&signature) {
            if seen.len() >= MAX_ROOTS {
                seen.clear();
            }
            self.invalidate_tree(root);
            seen.insert(root.to_path_buf(), signature);
        }
    }

    /// Starts or attaches an active watcher before beginning a tree walk, capturing its epoch.
    pub fn begin_watched_walk(&self, root: &Path) -> Option<(Arc<DirWatcher>, u64)> {
        if !self.is_enabled() {
            return None;
        }
        let canon_root = canonical_key(root);
        if !canon_root.is_dir() {
            return None;
        }
        // Never watch or cache under a case-sensitive NTFS directory (or ancestor), because
        // lowercased cache keys cannot distinguish case-only sibling names (`A` vs `a`).
        if dir_or_ancestor_case_sensitive_fresh(&canon_root) {
            self.cs_ancestors.write().insert(canon_root, true);
            return None;
        }
        let dw = self.ensure_watcher(&canon_root);
        if !dw.current() {
            return None;
        }
        let epoch = dw.tree_epoch.load(Ordering::Acquire);
        Some((dw, epoch))
    }

    /// Returns cached tree entries if the directory has an active non-dirty watcher at matching epoch.
    pub fn get_tree(
        &self,
        root: &Path,
        hidden: bool,
        no_ignore: bool,
        max_depth: Option<usize>,
    ) -> Option<Arc<TreeRecord>> {
        if !self.is_enabled() {
            return None;
        }
        // Most callers already resolved the path. On an exact key hit the
        // identity check also verifies that this spelling still resolves to
        // the watched directory, so no separate canonicalization is needed.
        let mut key = TreeKey {
            root: root.to_owned(),
            hidden,
            no_ignore,
            max_depth,
        };
        let mut record = self.trees.map.read().get(&key).cloned();
        if record.is_none() {
            key.root = canonical_key(root);
            record = self.trees.map.read().get(&key).cloned();
        }
        if let Some(rec) = record {
            if rec.watcher.current()
                && !rec.dirty.load(Ordering::Acquire)
                && rec.watcher_epoch == rec.watcher.tree_epoch.load(Ordering::Acquire)
            {
                self.trees.hits.fetch_add(1, Ordering::Relaxed);
                return Some(rec);
            }
        }
        self.trees.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Singleflight cold-walk coalescing for `(root, hidden, no_ignore, max_depth)`.
    pub fn get_or_lead_tree(
        &self,
        root: &Path,
        hidden: bool,
        no_ignore: bool,
        max_depth: Option<usize>,
        abort_flag: Option<&AtomicBool>,
    ) -> TreeLookup {
        if !self.is_enabled() {
            return TreeLookup::Bypass;
        }
        if let Some(rec) = self.get_tree(root, hidden, no_ignore, max_depth) {
            return TreeLookup::Hit(rec);
        }
        let canon_root = canonical_key(root);
        if !canon_root.is_dir() {
            return TreeLookup::Bypass;
        }
        let key = TreeKey {
            root: canon_root,
            hidden,
            no_ignore,
            max_depth,
        };
        for _ in 0..2 {
            let waiter = {
                let inflight = self.in_flight_trees.lock();
                if let Some(sig) = inflight.get(&key) {
                    Some(sig.clone())
                } else {
                    drop(inflight);
                    if let Some(rec) = self.get_tree(root, hidden, no_ignore, max_depth) {
                        return TreeLookup::Hit(rec);
                    }
                    let mut inflight = self.in_flight_trees.lock();
                    if let Some(sig) = inflight.get(&key) {
                        Some(sig.clone())
                    } else {
                        let sig = Arc::new((Mutex::new(false), Condvar::new()));
                        inflight.insert(key.clone(), sig.clone());
                        return TreeLookup::Lead(TreeBuildGuard {
                            in_flight: self.in_flight_trees.clone(),
                            key,
                            signal: sig,
                        });
                    }
                }
            };
            if let Some(sig) = waiter {
                let mut done = sig.0.lock();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !*done {
                    if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                        return TreeLookup::Bypass;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return TreeLookup::Bypass;
                    }
                    let step = (deadline - now).min(Duration::from_millis(100));
                    let _ = sig.1.wait_for(&mut done, step);
                }
                drop(done);
                if let Some(rec) = self.get_tree(root, hidden, no_ignore, max_depth) {
                    return TreeLookup::Hit(rec);
                }
            }
        }
        TreeLookup::Bypass
    }

    /// Look up the active watcher and its current `(reset_epoch, mutation_seq)` for a watched root.
    pub fn snapshot_watcher_for_root(&self, root: &Path) -> Option<(Arc<DirWatcher>, u64, u64)> {
        let canon = canonical_key(root);
        let lkey = lru_key(&canon);
        let clean = lkey.trim_end_matches('\\');
        let watchers = self.watchers.read();
        watchers
            .iter()
            .find(|wr| wr.lkey == clean && wr.watcher.current())
            .map(|wr| {
                let (r, m) = wr.watcher.snapshot_epochs();
                (wr.watcher.clone(), r, m)
            })
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn put_tree(
        &self,
        root: &Path,
        hidden: bool,
        no_ignore: bool,
        max_depth: Option<usize>,
        entries: Vec<CachedFileEntry>,
        skipped_ignored: usize,
        walk_ticket: Option<(Arc<DirWatcher>, u64)>,
    ) {
        let _ = self.put_tree_with_index(
            root,
            hidden,
            no_ignore,
            max_depth,
            entries,
            skipped_ignored,
            walk_ticket,
            None,
            None,
        );
    }

    /// Insert a cached `TreeRecord` and optional `WorkspaceTrigramIndex`.
    /// Validates `dw.tree_epoch` and `pre_epochs` (`reset_epoch`, `mutation_seq`) **inside** the
    /// `trees.map` write lock so no concurrent file modification can slip between validation
    /// and index visibility to `mark_trees_dirty_for_keys`.
    /// Returns `true` iff `trigram_index` was actually published (safe to persist to `.fidx`).
    #[allow(clippy::too_many_arguments)]
    pub fn put_tree_with_index(
        &self,
        root: &Path,
        hidden: bool,
        no_ignore: bool,
        max_depth: Option<usize>,
        mut entries: Vec<CachedFileEntry>,
        skipped_ignored: usize,
        walk_ticket: Option<(Arc<DirWatcher>, u64)>,
        pre_epochs: Option<(u64, u64)>,
        trigram_index: Option<Arc<crate::trigram_index::WorkspaceTrigramIndex>>,
    ) -> bool {
        if !self.is_enabled() || entries.len() > MAX_CACHED_TREE_ENTRIES {
            return false;
        }
        let canon_root = canonical_key(root);
        if !canon_root.is_dir() {
            return false;
        }
        let (dw, walk_epoch) = match walk_ticket {
            Some((dw, epoch)) => {
                if !dw.current()
                    || !dw.matches_root(&canon_root)
                    || dw.tree_epoch.load(Ordering::Acquire) != epoch
                {
                    return false;
                }
                (dw, epoch)
            }
            None => {
                let dw = self.ensure_watcher(&canon_root);
                if !dw.current() {
                    return false;
                }
                let ep = dw.tree_epoch.load(Ordering::Acquire);
                (dw, ep)
            }
        };

        for e in &mut entries {
            if !e.rel_path.is_empty() && e.rel_path != "." && !e.rel_path.starts_with("..") {
                e.abs_path = canon_root.join(e.rel_path.replace('/', "\\"));
            }
        }

        let key = TreeKey {
            root: canon_root.clone(),
            hidden,
            no_ignore,
            max_depth,
        };
        let mut trees = self.trees.map.write();
        if !dw.is_active() || dw.tree_epoch.load(Ordering::Acquire) != walk_epoch {
            return false;
        }
        let idx_clean = trigram_index.is_some()
            && pre_epochs.is_some_and(|(pr, pm)| dw.is_unchanged(pr, pm));
        let published_idx = if idx_clean { trigram_index } else { None };
        let rec = Arc::new(TreeRecord {
            root: canon_root,
            hidden,
            no_ignore,
            max_depth,
            entries: Arc::new(entries),
            skipped_ignored,
            dirty: Arc::new(AtomicBool::new(false)),
            watcher_id: dw.id,
            watcher: dw.clone(),
            watcher_epoch: walk_epoch,
            built_at: Instant::now(),
            trigram_index: RwLock::new(published_idx),
            index_building: AtomicBool::new(false),
        });
        if trees.len() >= 24 && !trees.contains_key(&key) {
            trees.clear();
        }
        trees.insert(key, rec);
        idx_clean
    }

    /// Snapshot active, clean `(root_lkey, root_lkey_slash, Arc<WorkspaceTrigramIndex>)`
    /// where each tree's own covering watcher is active and matches `rec.watcher_epoch`.
    fn snapshot_clean_line_count_indexes(
        &self,
    ) -> Vec<(String, String, Arc<crate::trigram_index::WorkspaceTrigramIndex>)> {
        if !self.is_enabled() {
            return Vec::new();
        }
        let active_watchers: Vec<(String, u64, u64)> = {
            let watchers = self.watchers.read();
            watchers
                .iter()
                .filter(|wr| wr.watcher.current())
                .map(|wr| {
                    (
                        wr.lkey.clone(),
                        wr.watcher.id,
                        wr.watcher.tree_epoch.load(Ordering::Acquire),
                    )
                })
                .collect()
        };
        if active_watchers.is_empty() {
            return Vec::new();
        }
        let trees = self.trees.map.read();
        let mut out: Vec<(String, String, PathBuf, Arc<crate::trigram_index::WorkspaceTrigramIndex>)> =
            Vec::new();
        for rec in trees.values() {
            if rec.dirty.load(Ordering::Acquire) {
                continue;
            }
            let rec_key = lru_key(&rec.root);
            let rec_clean = rec_key.trim_end_matches('\\');
            let watcher_ok = active_watchers.iter().any(|(wl, wid, wep)| {
                wl == rec_clean && *wid == rec.watcher_id && *wep == rec.watcher_epoch
            });
            if !watcher_ok {
                continue;
            }
            if let Some(ref idx) = *rec.trigram_index.read() {
                let rec_slash = format!("{rec_clean}\\");
                out.push((
                    rec_clean.to_string(),
                    rec_slash,
                    rec.root.clone(),
                    idx.clone(),
                ));
            }
        }
        if out.len() > 1 {
            // Only discard when two cached trees have DISTINCT exact canonical roots that fold to
            // the same lowercased `lru_key` (e.g. sibling roots `A` and `a`), NOT ordinary filter
            // variants (`hidden=false` vs `hidden=true`) sharing the exact same canonical root.
            let mut roots_by_lkey: HashMap<&str, Option<&Path>> = HashMap::with_capacity(out.len());
            let mut any_conflict = false;
            for (rl, _, exact_root, _) in &out {
                match roots_by_lkey.get_mut(rl.as_str()) {
                    None => {
                        roots_by_lkey.insert(rl.as_str(), Some(exact_root.as_path()));
                    }
                    Some(slot) => {
                        if slot.is_some_and(|prev| prev != exact_root.as_path()) {
                            *slot = None;
                            any_conflict = true;
                        }
                    }
                }
            }
            if any_conflict {
                let conflicting: std::collections::HashSet<String> = roots_by_lkey
                    .into_iter()
                    .filter(|(_, v)| v.is_none())
                    .map(|(k, _)| k.to_string())
                    .collect();
                out.retain(|(rl, _, _, _)| !conflicting.contains(rl));
            }
        }
        out.into_iter()
            .map(|(rl, rs, _, idx)| (rl, rs, idx))
            .collect()
    }

    /// Fast zero-syscall lookup of cached `(line_count, byte_size)` for a single path.
    pub fn get_cached_line_count(&self, path: &Path) -> Option<(usize, usize)> {
        let indexes = self.snapshot_clean_line_count_indexes();
        if indexes.is_empty() {
            return None;
        }
        with_lru_key(path, |raw_key| {
            let clean = raw_key.trim_end_matches('\\');
            for (rl, rl_slash, idx) in &indexes {
                if lkey_is_under(clean, rl, rl_slash) {
                    if let Some(res) = idx.get_clean_line_count(raw_key) {
                        return Some(res);
                    }
                }
            }
            None
        })
    }

    /// Lock-free batch lookup of cached `(line_count, byte_size)` for many paths in ONE
    /// snapshot (zero per-file RwLock acquisitions, zero per-file heap allocations).
    pub fn batch_get_cached_line_counts(
        &self,
        paths: &[Result<PathBuf, String>],
    ) -> Vec<Option<(usize, usize)>> {
        let mut results = vec![None; paths.len()];
        let indexes = self.snapshot_clean_line_count_indexes();
        if indexes.is_empty() {
            return results;
        }
        let mut key_buf = String::with_capacity(256);
        for (i, path_res) in paths.iter().enumerate() {
            let Ok(path) = path_res else {
                continue;
            };
            lru_key_into(path, &mut key_buf);
            let clean = key_buf.trim_end_matches('\\');
            for (rl, rl_slash, idx) in &indexes {
                if lkey_is_under(clean, rl, rl_slash) {
                    if let Some(res) = idx.get_clean_line_count(&key_buf) {
                        results[i] = Some(res);
                        break;
                    }
                }
            }
        }
        results
    }

    /// Persist a serialized `.fidx` disk index asynchronously so queries never wait for disk I/O,
    /// while tracking the handle for clean flush on MCP/batch exit.
    pub fn schedule_disk_index_save(
        &self,
        watcher: &DirWatcher,
        hidden: bool,
        no_ignore: bool,
        max_depth: Option<usize>,
        idx: Arc<crate::trigram_index::WorkspaceTrigramIndex>,
        rel_paths: Vec<String>,
    ) {
        if !self.is_enabled() {
            return;
        }
        // Bind the write to the original directory even if the name changes
        // before the asynchronous writer gets scheduled.
        let Some(id) = watcher.directory_id else {
            return;
        };
        let root = watcher.root.clone();
        let handle = thread::spawn(move || {
            if let Some(bytes) = idx.serialize_to_bytes(&rel_paths) {
                crate::trigram_index::save_disk_index(
                    &root, id, hidden, no_ignore, max_depth, &bytes,
                );
            }
        });
        let mut pending = self.pending_index_writes.lock();
        pending.retain(|h| !h.is_finished());
        pending.push(handle);
    }

    pub fn flush_pending_index_writes(&self) {
        let handles: Vec<thread::JoinHandle<()>> = {
            let mut pending = self.pending_index_writes.lock();
            std::mem::take(&mut *pending)
        };
        for h in handles {
            let _ = h.join();
        }
    }

    fn ensure_watcher(&self, canon_root: &Path) -> Arc<DirWatcher> {
        let canon_lkey = lru_key(canon_root);
        let canon_clean = canon_lkey.trim_end_matches('\\');
        let mut evicted: Vec<WatchedRoot> = Vec::new();
        {
            let mut watchers = self.watchers.write();
            let mut i = 0;
            while i < watchers.len() {
                if !watchers[i].watcher.active.load(Ordering::Acquire)
                    || watchers[i].watcher.stop.load(Ordering::Acquire)
                    || (watchers[i].lkey == canon_clean && watchers[i].watcher.is_gone())
                {
                    if let Some(dead) = watchers.remove(i) {
                        evicted.push(dead);
                    }
                } else {
                    i += 1;
                }
            }
            if let Some(existing) = watchers.iter().find(|wr| wr.lkey == canon_clean) {
                let ret = existing.watcher.clone();
                drop(watchers);
                self.cleanup_evicted_watchers(evicted);
                return ret;
            }
        }

        // Release `self.watchers` lock before waiting on `ready_rx.recv_timeout(500ms)`.
        let watcher = spawn_dir_watcher(
            canon_root.to_path_buf(),
            Arc::clone(&self.contents),
            Arc::clone(&self.trees.map),
        );
        let mut duplicate_to_stop: Option<Arc<DirWatcher>> = None;
        let ret = {
            let mut watchers = self.watchers.write();
            if let Some(existing) = watchers
                .iter()
                .find(|wr| wr.lkey == canon_clean && !wr.watcher.is_gone())
            {
                duplicate_to_stop = Some(watcher);
                existing.watcher.clone()
            } else {
                if watcher.active.load(Ordering::Acquire) {
                    while watchers.len() >= MAX_WATCHED_ROOTS {
                        if let Some(old) = watchers.pop_front() {
                            evicted.push(old);
                        }
                    }
                    watchers.push_back(watched_root(canon_root.to_path_buf(), watcher.clone()));
                }
                watcher
            }
        };

        if let Some(dup) = duplicate_to_stop {
            dup.stop_and_join();
        }
        self.cleanup_evicted_watchers(evicted);
        ret
    }

    fn cleanup_evicted_watchers(&self, evicted: Vec<WatchedRoot>) {
        if evicted.is_empty() {
            return;
        }
        for wr in &evicted {
            wr.watcher.stop_and_join();
        }
        {
            let mut trees = self.trees.map.write();
            for wr in &evicted {
                trees.retain(|k, _| !paths_ci_prefix(&k.root, &wr.path));
            }
        }
        for wr in &evicted {
            self.remove_content_under(&wr.lkey);
        }
    }

    fn covering_watcher_for_lkey(&self, canon_lkey: &str) -> Option<Arc<DirWatcher>> {
        let canon_clean = canon_lkey.trim_end_matches('\\');
        let watchers = self.watchers.read();
        let mut best: Option<(usize, Arc<DirWatcher>)> = None;
        for wr in watchers.iter() {
            if wr.watcher.active.load(Ordering::Acquire)
                && !wr.watcher.stop.load(Ordering::Acquire)
                && lkey_is_under(canon_clean, &wr.lkey, &wr.lkey_slash)
            {
                let plen = wr.lkey.len();
                if best.as_ref().is_none_or(|(b_len, _)| plen > *b_len) {
                    best = Some((plen, wr.watcher.clone()));
                }
            }
        }
        best.map(|(_, dw)| dw).filter(|dw| dw.current())
    }

    // The caller validates this tree's directory once before and after visiting
    // its entries. Never substitute a different watcher's bytes during the walk.
    pub(crate) fn tree_bytes(&self, path: &Path, tree: &TreeRecord) -> Option<Arc<Vec<u8>>> {
        with_lru_key(path, |key| {
            let shard = self.content_shard(key);
            let epoch = tree.watcher.reset_epoch.load(Ordering::Acquire);
            let bytes = shard
                .lru
                .read()
                .get_checked_watched(key, tree.watcher_id, epoch)?;
            shard.hits.fetch_add(1, Ordering::Relaxed);
            Some(bytes)
        })
    }

    fn with_raw_watched<T>(
        &self,
        path: &Path,
        f: impl FnOnce(&ContentLru, &str, u64, u64) -> Option<T>,
    ) -> Option<T> {
        with_lru_key(path, |key| {
            let shard = self.content_shard(key);
            // A cold walk probes every file. A miss needs no directory open.
            // Release the shard before checking the watcher, then recheck the hit.
            if !shard.lru.read().contains_key(key) {
                return None;
            }
            let dw = self.covering_watcher_for_lkey(key)?;
            let out = f(&shard.lru.read(), key, dw.id, dw.reset_epoch.load(Ordering::Acquire))?;
            shard.hits.fetch_add(1, Ordering::Relaxed);
            Some(out)
        })
    }

    pub(crate) fn probe_raw_watched_bytes(&self, path: &Path) -> Option<Arc<Vec<u8>>> {
        self.with_raw_watched(path, |lru, key, wid, ep| lru.get_checked_watched(key, wid, ep))
    }

    fn probe_raw_watched_search(&self, path: &Path, text_mode: bool) -> Option<SearchReadResult> {
        self.with_raw_watched(path, |lru, key, wid, ep| {
            match lru.get_search_checked_watched(key, wid, ep) {
                Some(SearchReadResult::SkipBinary) if text_mode => None,
                other => other,
            }
        })
    }

    /// Fast O(1) read-lock cache lookup returning `None` on miss (used for cache-only fast path).
    pub fn get_cached_bytes(&self, path: &Path) -> Option<Arc<Vec<u8>>> {
        if !self.is_enabled() {
            return None;
        }
        if let Some(bytes) = self.probe_raw_watched_bytes(path) {
            return Some(bytes);
        }
        if is_symlink_or_reparse(path) {
            return None;
        }
        let canon = canonical_key(path);
        if canon != path && is_symlink_or_reparse(&canon) {
            return None;
        }
        if self.path_has_case_sensitive_component(&canon) {
            return None;
        }
        enum Lookup {
            Hit(Arc<Vec<u8>>),
            VerifyUnwatched(String, u64, u128, Arc<Vec<u8>>),
            Miss,
        }
        let outcome = with_lru_key(&canon, |key| {
            let dw_opt = self.covering_watcher_for_lkey(key);
            let shard = self.content_shard(key);
            if let Some(dw) = dw_opt {
                let cur_ep = dw.reset_epoch.load(Ordering::Acquire);
                let guard = shard.lru.read();
                let Some((watcher_id, content_epoch, size, mtime_ns, bytes)) = guard.peek_entry(key)
                else {
                    return Lookup::Miss;
                };
                if watcher_id == dw.id {
                    if content_epoch == cur_ep {
                        guard.mark_referenced(key);
                        shard.hits.fetch_add(1, Ordering::Relaxed);
                        return Lookup::Hit(bytes);
                    }
                    shard.misses.fetch_add(1, Ordering::Relaxed);
                    return Lookup::Miss;
                }
                if watcher_id == 0 {
                    return Lookup::VerifyUnwatched(key.to_string(), size, mtime_ns, bytes);
                }
                Lookup::Miss
            } else {
                let guard = shard.lru.read();
                let Some((watcher_id, _, size, mtime_ns, bytes)) = guard.peek_entry(key) else {
                    return Lookup::Miss;
                };
                if watcher_id == 0 {
                    Lookup::VerifyUnwatched(key.to_string(), size, mtime_ns, bytes)
                } else {
                    Lookup::Miss
                }
            }
        });

        match outcome {
            Lookup::Hit(bytes) => Some(bytes),
            Lookup::Miss => None,
            Lookup::VerifyUnwatched(key, size, mtime_ns, bytes) => {
                // Unwatched entry (watcher_id == 0): never serve unchecked; verify disk metadata outside lock.
                let meta = fs::symlink_metadata(&canon).ok()?;
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & 0x0400) != 0
                    || !meta.is_file()
                {
                    return None;
                }
                let shard = self.content_shard(&key);
                if metadata_sig(&meta) == (size, mtime_ns) && disk_matches(&canon, &bytes) {
                    shard.lru.read().mark_referenced(&key);
                    shard.hits.fetch_add(1, Ordering::Relaxed);
                    Some(bytes)
                } else {
                    shard.misses.fetch_add(1, Ordering::Relaxed);
                    None
                }
            }
        }
    }

    /// Reads file bytes with metadata validation against the hot CLOCK cache.
    pub fn read_file_verified(&self, path: &Path) -> std::io::Result<Arc<Vec<u8>>> {
        if !self.is_enabled() {
            return fs::read(path).map(Arc::new);
        }
        if let Some(hit) = self.probe_raw_watched_bytes(path) {
            return Ok(hit);
        }
        let raw_meta = fs::symlink_metadata(path)?;
        let raw_is_link = raw_meta.file_type().is_symlink()
            || (raw_meta.file_attributes() & 0x0400) != 0;
        if !raw_is_link && raw_meta.is_file() && !self.path_has_case_sensitive_component(path) {
            let (raw_size, raw_mtime_ns) = metadata_sig(&raw_meta);
            if raw_size <= MAX_SINGLE_CACHED_FILE_BYTES as u64 {
                if let Some(hit) = with_lru_key(path, |k| {
                    let shard = self.content_shard(k);
                    let hit = shard.lru.read().get_if_matching(k, raw_size, raw_mtime_ns)?;
                    if !disk_matches(path, &hit) {
                        return None;
                    }
                    shard.hits.fetch_add(1, Ordering::Relaxed);
                    Some(hit)
                }) {
                    return Ok(hit);
                }
            }
        }
        let canon = canonical_key(path);
        if raw_is_link || self.path_has_case_sensitive_component(&canon) {
            return fs::read(&canon).map(Arc::new);
        }
        let meta = if canon == path {
            raw_meta
        } else {
            let canon_meta = fs::symlink_metadata(&canon)?;
            if canon_meta.file_type().is_symlink()
                || (canon_meta.file_attributes() & 0x0400) != 0
            {
                return fs::read(&canon).map(Arc::new);
            }
            canon_meta
        };
        let (size, mtime_ns) = metadata_sig(&meta);
        if size > MAX_SINGLE_CACHED_FILE_BYTES as u64 {
            with_lru_key(&canon, |k| self.remove_content_key_if_present(k));
            return fs::read(&canon).map(Arc::new);
        }
        enum VerifiedLookup {
            Hit(Arc<Vec<u8>>),
            Miss(String),
        }
        let key = match with_lru_key(&canon, |k| {
            if canon != path {
                let shard = self.content_shard(k);
                let hit = shard.lru.read().get_if_matching(k, size, mtime_ns);
                if let Some(hit) = hit.filter(|bytes| disk_matches(&canon, bytes)) {
                    shard.hits.fetch_add(1, Ordering::Relaxed);
                    return VerifiedLookup::Hit(hit);
                }
            }
            VerifiedLookup::Miss(k.to_string())
        }) {
            VerifiedLookup::Hit(hit) => return Ok(hit),
            VerifiedLookup::Miss(key) => key,
        };
        let shard = self.content_shard(&key);
        shard.misses.fetch_add(1, Ordering::Relaxed);
        let mut file = fs::File::open(&canon)?;
        let h_meta = file.metadata()?;
        let (h_size, h_mtime_ns) = metadata_sig(&h_meta);
        if h_size > MAX_SINGLE_CACHED_FILE_BYTES as u64 {
            let mut raw = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut raw)?;
            self.remove_content_key_if_present(&key);
            return Ok(Arc::new(raw));
        }
        let mut raw = Vec::with_capacity(h_size as usize);
        std::io::Read::take(&mut file, (MAX_SINGLE_CACHED_FILE_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_SINGLE_CACHED_FILE_BYTES {
            std::io::Read::read_to_end(&mut file, &mut raw)?;
            self.remove_content_key_if_present(&key);
            return Ok(Arc::new(raw));
        }
        let bytes = Arc::new(raw);
        if file_link_count(&file) == 1
            && bytes.len() as u64 == h_size
            && !is_binary_sample(&bytes[..bytes.len().min(8192)])
        {
            shard
                .lru
                .write()
                .insert(key, h_size, h_mtime_ns, 0, 0, bytes.clone());
        } else {
            self.remove_content_key_if_present(&key);
        }
        Ok(bytes)
    }

    /// Fast hot-walk file read when `ReadDirectoryChangesW` guarantees eviction on writes.
    pub fn read_file_for_watched_walk(&self, path: &Path) -> std::io::Result<Arc<Vec<u8>>> {
        if !self.is_enabled() {
            return fs::read(path).map(Arc::new);
        }
        if let Some(hit) = self.probe_raw_watched_bytes(path) {
            return Ok(hit);
        }
        if is_symlink_or_reparse(path) {
            return fs::read(path).map(Arc::new);
        }
        let canon = canonical_key(path);
        if is_symlink_or_reparse(&canon) || self.path_has_case_sensitive_component(&canon) {
            return fs::read(&canon).map(Arc::new);
        }
        enum WalkLookup {
            Hit(Arc<Vec<u8>>),
            Miss {
                key: String,
                dw_opt: Option<Arc<DirWatcher>>,
                pre_tag: Option<(u64, u64, u64)>,
            },
        }
        let (key, dw_opt, pre_tag) = match with_lru_key(&canon, |k| {
            let dw_opt = self.covering_watcher_for_lkey(k);
            let pre_tag = dw_opt.as_ref().map(|dw| {
                let (pre_reset, pre_mut) = dw.snapshot_epochs();
                (dw.id, pre_reset, pre_mut)
            });
            if let Some((wid, pre_reset, _)) = pre_tag {
                let shard = self.content_shard(k);
                if let Some(hit) = shard.lru.read().get_checked_watched(k, wid, pre_reset) {
                    shard.hits.fetch_add(1, Ordering::Relaxed);
                    return WalkLookup::Hit(hit);
                }
            }
            WalkLookup::Miss {
                key: k.to_string(),
                dw_opt,
                pre_tag,
            }
        }) {
            WalkLookup::Hit(hit) => return Ok(hit),
            WalkLookup::Miss {
                key,
                dw_opt,
                pre_tag,
            } => (key, dw_opt, pre_tag),
        };
        let shard = self.content_shard(&key);
        shard.misses.fetch_add(1, Ordering::Relaxed);
        let mut file = fs::File::open(&canon)?;
        let meta = file.metadata()?;
        let (size, mtime_ns) = metadata_sig(&meta);
        if size > MAX_SINGLE_CACHED_FILE_BYTES as u64 {
            let mut raw = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut raw)?;
            self.remove_content_key_if_present(&key);
            return Ok(Arc::new(raw));
        }
        let mut raw = Vec::with_capacity(size as usize);
        std::io::Read::take(&mut file, (MAX_SINGLE_CACHED_FILE_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_SINGLE_CACHED_FILE_BYTES {
            std::io::Read::read_to_end(&mut file, &mut raw)?;
            self.remove_content_key_if_present(&key);
            return Ok(Arc::new(raw));
        }
        let bytes = Arc::new(raw);
        if file_link_count(&file) == 1
            && bytes.len() <= MAX_SINGLE_CACHED_FILE_BYTES
            && bytes.len() as u64 == size
            && !is_binary_sample(&bytes[..bytes.len().min(8192)])
        {
            if let (Some(dw), Some((wid, pre_reset, pre_mut))) = (dw_opt, pre_tag) {
                if dw.is_unchanged(pre_reset, pre_mut) {
                    shard
                        .lru
                        .write()
                        .insert(key, size, mtime_ns, wid, pre_reset, bytes.clone());
                }
            } else {
                shard
                    .lru
                    .write()
                    .insert(key, size, mtime_ns, 0, 0, bytes.clone());
            }
        } else {
            self.remove_content_key_if_present(&key);
        }
        Ok(bytes)
    }

    /// Epoch-safe search lookup with negative binary caching (including 8 KiB probe for >512 KiB files).
    pub(crate) fn read_or_probe_for_search(
        &self,
        path: &Path,
        text_mode: bool,
    ) -> std::io::Result<SearchReadResult> {
        if !self.is_enabled() {
            return Ok(SearchReadResult::StreamFromDisk);
        }
        if let Some(res) = self.probe_raw_watched_search(path, text_mode) {
            return Ok(res);
        }
        if is_symlink_or_reparse(path) {
            return Ok(SearchReadResult::StreamFromDisk);
        }
        let canon = canonical_key(path);
        if (canon != path && is_symlink_or_reparse(&canon))
            || self.path_has_case_sensitive_component(&canon)
        {
            return Ok(SearchReadResult::StreamFromDisk);
        }

        let key = lru_key(&canon);
        let dw_opt = self.covering_watcher_for_lkey(&key);
        let pre_tag = dw_opt.as_ref().map(|dw| {
            let (pre_reset, pre_mut) = dw.snapshot_epochs();
            (dw.id, pre_reset, pre_mut)
        });
        let shard = self.content_shard(&key);

        if let Some((wid, pre_reset, _)) = pre_tag {
            let guard = shard.lru.read();
            if let Some(res) = guard.get_search_checked_watched(&key, wid, pre_reset) {
                if !text_mode || !matches!(res, SearchReadResult::SkipBinary) {
                    shard.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(res);
                }
            }
        }

        let mut file = fs::File::open(&canon)?;
        let meta = file.metadata()?;
        let (size, mtime_ns) = metadata_sig(&meta);

        shard.misses.fetch_add(1, Ordering::Relaxed);
        if size > MAX_SINGLE_CACHED_FILE_BYTES as u64 {
            if !text_mode {
                let mut probe = [0u8; 8192];
                let n = std::io::Read::read(&mut file, &mut probe)?;
                if is_binary_sample(&probe[..n]) {
                    if let (Some(dw), Some((wid, pre_reset, pre_mut))) = (dw_opt, pre_tag) {
                        if dw.is_unchanged(pre_reset, pre_mut) {
                            shard
                                .lru
                                .write()
                                .insert_binary(key, size, mtime_ns, wid, pre_reset);
                        }
                    }
                    return Ok(SearchReadResult::SkipBinary);
                }
            }
            self.remove_content_key_if_present(&key);
            return Ok(SearchReadResult::StreamFromDisk);
        }

        let mut raw = Vec::with_capacity(size as usize);
        std::io::Read::take(&mut file, (MAX_SINGLE_CACHED_FILE_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_SINGLE_CACHED_FILE_BYTES {
            self.remove_content_key_if_present(&key);
            if !text_mode && is_binary_sample(&raw[..raw.len().min(8192)]) {
                return Ok(SearchReadResult::SkipBinary);
            }
            return Ok(SearchReadResult::StreamFromDisk);
        }
        let single_link = file_link_count(&file) == 1;
        let is_bin = is_binary_sample(&raw[..raw.len().min(8192)]);
        if is_bin {
            if single_link && raw.len() as u64 == size {
                if let (Some(dw), Some((wid, pre_reset, pre_mut))) = (&dw_opt, pre_tag) {
                    if dw.is_unchanged(pre_reset, pre_mut) {
                        shard
                            .lru
                            .write()
                            .insert_binary(key, size, mtime_ns, wid, pre_reset);
                    }
                }
            } else {
                self.remove_content_key_if_present(&key);
            }
            if !text_mode {
                return Ok(SearchReadResult::SkipBinary);
            }
            return Ok(SearchReadResult::Bytes(Arc::new(raw)));
        }

        let bytes = Arc::new(raw);
        if single_link && bytes.len() as u64 == size {
            if let (Some(dw), Some((wid, pre_reset, pre_mut))) = (dw_opt, pre_tag) {
                if dw.is_unchanged(pre_reset, pre_mut) {
                    shard
                        .lru
                        .write()
                        .insert(key, size, mtime_ns, wid, pre_reset, bytes.clone());
                }
            } else {
                shard
                    .lru
                    .write()
                    .insert(key, size, mtime_ns, 0, 0, bytes.clone());
            }
        } else {
            self.remove_content_key_if_present(&key);
        }
        Ok(SearchReadResult::Bytes(bytes))
    }

    fn snapshot_active_watchers(&self) -> Vec<(String, String, Arc<DirWatcher>, u64, u64)> {
        let watchers = self.watchers.read();
        watchers
            .iter()
            .filter(|wr| wr.watcher.current())
            .map(|wr| {
                let (pre_reset, pre_mut) = wr.watcher.snapshot_epochs();
                (
                    wr.lkey.clone(),
                    wr.lkey_slash.clone(),
                    wr.watcher.clone(),
                    pre_reset,
                    pre_mut,
                )
            })
            .collect()
    }

    fn validate_batch_path(
        p: &Path,
        size: u64,
        mtime_ns: u128,
        watchers_snap: &[(String, String, Arc<DirWatcher>, u64, u64)],
    ) -> Option<(usize, String, Arc<DirWatcher>, u64, u64)> {
        let raw_meta = fs::symlink_metadata(p).ok()?;
        if raw_meta.file_type().is_symlink() || (raw_meta.file_attributes() & 0x0400) != 0 {
            return None;
        }
        let canon = canonical_key(p);
        let meta = if canon == p {
            raw_meta
        } else {
            fs::symlink_metadata(&canon).ok()?
        };
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & 0x0400) != 0
            || !meta.is_file()
            || metadata_sig(&meta) != (size, mtime_ns)
        {
            return None;
        }
        let key = lru_key(&canon);
        let key_clean = key.trim_end_matches('\\');
        let mut best_dw: Option<(usize, &Arc<DirWatcher>, u64, u64)> = None;
        for (root_lkey, root_slash, dw, pre_reset, pre_mut) in watchers_snap {
            if lkey_is_under(key_clean, root_lkey, root_slash) {
                let plen = root_lkey.len();
                if best_dw.as_ref().is_none_or(|(bl, _, _, _)| plen > *bl) {
                    best_dw = Some((plen, dw, *pre_reset, *pre_mut));
                }
            }
        }
        let (_, dw, pre_reset, pre_mut) = best_dw?;
        if !dw.is_unchanged(pre_reset, pre_mut) {
            return None;
        }
        let idx = content_shard_index(&key);
        Some((idx, key, dw.clone(), pre_reset, pre_mut))
    }

    fn validate_batch_sharded<T, V, F>(
        items: Vec<T>,
        watchers_snap: &[(String, String, Arc<DirWatcher>, u64, u64)],
        validate_one: F,
    ) -> ([Vec<V>; CACHE_SHARD_COUNT], bool)
    where
        T: Send,
        V: Send,
        F: Fn(T, &[(String, String, Arc<DirWatcher>, u64, u64)]) -> Option<(usize, V)> + Sync,
    {
        const PARALLEL_THRESHOLD: usize = 128;
        let workers = if items.len() >= PARALLEL_THRESHOLD {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(4)
        } else {
            1
        };

        if workers <= 1 {
            let mut by_shard: [Vec<V>; CACHE_SHARD_COUNT] = std::array::from_fn(|_| Vec::new());
            let mut any = false;
            for item in items {
                if let Some((idx, v)) = validate_one(item, watchers_snap) {
                    by_shard[idx].push(v);
                    any = true;
                }
            }
            return (by_shard, any);
        }

        let mut items = items;
        let chunk_size = items.len().div_ceil(workers);
        let mut chunks: Vec<Vec<T>> = Vec::with_capacity(workers);
        while !items.is_empty() {
            let take = chunk_size.min(items.len());
            chunks.push(items.drain(..take).collect());
        }

        let partials: Vec<[Vec<V>; CACHE_SHARD_COUNT]> = std::thread::scope(|s| {
            let handles: Vec<_> = chunks
                .into_iter()
                .map(|chunk| {
                    let validate_ref = &validate_one;
                    s.spawn(move || {
                        let mut local: [Vec<V>; CACHE_SHARD_COUNT] =
                            std::array::from_fn(|_| Vec::new());
                        for item in chunk {
                            if let Some((idx, v)) = validate_ref(item, watchers_snap) {
                                local[idx].push(v);
                            }
                        }
                        local
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_else(|_| std::array::from_fn(|_| Vec::new())))
                .collect()
        });

        let mut by_shard: [Vec<V>; CACHE_SHARD_COUNT] = std::array::from_fn(|_| Vec::new());
        let mut any = false;
        for partial in partials {
            for (dst, mut src) in by_shard.iter_mut().zip(partial) {
                if !src.is_empty() {
                    any = true;
                    dst.append(&mut src);
                }
            }
        }
        (by_shard, any)
    }

    #[cfg(test)]
    pub fn put_file_bytes_batch(&self, items: Vec<(PathBuf, u64, u128, Arc<Vec<u8>>)>) {
        self.put_file_bytes_batch_inner(items, None);
    }

    /// Validated non-canonical batch insert bound to a pre-walk watcher snapshot `(dw, pre_reset, pre_mut)`.
    /// Discards the batch if any concurrent mutation arrived during or after the walk.
    pub(crate) fn put_file_bytes_batch_for_walk(
        &self,
        dw: &Arc<DirWatcher>,
        pre_reset: u64,
        pre_mut: u64,
        items: Vec<(PathBuf, u64, u128, Arc<Vec<u8>>)>,
    ) {
        self.put_file_bytes_batch_inner(items, Some((dw, pre_reset, pre_mut)));
    }

    fn put_file_bytes_batch_inner(
        &self,
        items: Vec<(PathBuf, u64, u128, Arc<Vec<u8>>)>,
        walk_guard: Option<(&Arc<DirWatcher>, u64, u64)>,
    ) {
        if !self.is_enabled() || items.is_empty() {
            return;
        }
        if let Some((wdw, pr, pm)) = walk_guard {
            if !wdw.is_unchanged(pr, pm) {
                return;
            }
        }
        let watchers_snap = self.snapshot_active_watchers();
        if watchers_snap.is_empty() {
            return;
        }

        struct ValidatedBatchItem {
            key: String,
            size: u64,
            mtime_ns: u128,
            dw: Arc<DirWatcher>,
            pre_reset: u64,
            pre_mut: u64,
            bytes: Arc<Vec<u8>>,
        }

        let (by_shard, any_validated) = Self::validate_batch_sharded(
            items,
            &watchers_snap,
            |(p, size, mtime_ns, bytes), snap| {
                if bytes.len() > MAX_SINGLE_CACHED_FILE_BYTES
                    || self.path_has_case_sensitive_component(&p)
                {
                    return None;
                }
                let (idx, key, dw, pre_reset, pre_mut) =
                    Self::validate_batch_path(&p, size, mtime_ns, snap)?;
                Some((
                    idx,
                    ValidatedBatchItem {
                        key,
                        size,
                        mtime_ns,
                        dw,
                        pre_reset,
                        pre_mut,
                        bytes,
                    },
                ))
            },
        );

        if !any_validated {
            return;
        }
        for (shard, batch) in self.contents.iter().zip(by_shard) {
            if batch.is_empty() {
                continue;
            }
            if let Some((wdw, pr, pm)) = walk_guard {
                if !wdw.is_unchanged(pr, pm) {
                    return;
                }
            }
            let mut lru = shard.lru.write();
            if let Some((wdw, pr, pm)) = walk_guard {
                if !wdw.is_unchanged(pr, pm) {
                    return;
                }
            }
            for item in batch {
                if item.dw.is_unchanged(item.pre_reset, item.pre_mut) {
                    lru.insert(
                        item.key,
                        item.size,
                        item.mtime_ns,
                        item.dw.id,
                        item.pre_reset,
                        item.bytes,
                    );
                }
            }
        }
    }

    /// Zero-syscall bulk insert for files already opened and verified non-reparse during a canonical watched walk.
    pub(crate) fn put_watched_walk_bytes_batch(
        &self,
        dw: &Arc<DirWatcher>,
        pre_reset: u64,
        pre_mut: u64,
        items: Vec<(PathBuf, u64, u128, Arc<Vec<u8>>)>,
    ) {
        if !self.is_enabled() || items.is_empty() || !dw.is_unchanged(pre_reset, pre_mut) {
            return;
        }
        type WalkByteShardItem = (String, u64, u128, Arc<Vec<u8>>);
        let mut by_shard: [Vec<WalkByteShardItem>; CACHE_SHARD_COUNT] =
            std::array::from_fn(|_| Vec::new());
        let mut any = false;
        for (p, size, mtime_ns, bytes) in items {
            if bytes.len() > MAX_SINGLE_CACHED_FILE_BYTES {
                continue;
            }
            let key = lru_key(&p);
            let idx = content_shard_index(&key);
            by_shard[idx].push((key, size, mtime_ns, bytes));
            any = true;
        }
        if !any {
            return;
        }
        for (shard, batch) in self.contents.iter().zip(by_shard) {
            if batch.is_empty() {
                continue;
            }
            if !dw.is_unchanged(pre_reset, pre_mut) {
                return;
            }
            let mut lru = shard.lru.write();
            if !dw.is_unchanged(pre_reset, pre_mut) {
                return;
            }
            for (key, size, mtime_ns, bytes) in batch {
                lru.insert(key, size, mtime_ns, dw.id, pre_reset, bytes);
            }
        }
    }

    /// Zero-syscall bulk binary negative-cache insert for a verified canonical watched walk.
    pub(crate) fn put_watched_walk_binary_batch(
        &self,
        dw: &Arc<DirWatcher>,
        pre_reset: u64,
        pre_mut: u64,
        items: Vec<(PathBuf, u64, u128)>,
    ) {
        if !self.is_enabled() || items.is_empty() || !dw.is_unchanged(pre_reset, pre_mut) {
            return;
        }
        let mut by_shard: [Vec<(String, u64, u128)>; CACHE_SHARD_COUNT] =
            std::array::from_fn(|_| Vec::new());
        for (p, size, mtime_ns) in items {
            let key = lru_key(&p);
            let idx = content_shard_index(&key);
            by_shard[idx].push((key, size, mtime_ns));
        }
        for (shard, batch) in self.contents.iter().zip(by_shard) {
            if batch.is_empty() {
                continue;
            }
            if !dw.is_unchanged(pre_reset, pre_mut) {
                return;
            }
            let mut lru = shard.lru.write();
            if !dw.is_unchanged(pre_reset, pre_mut) {
                return;
            }
            for (key, size, mtime_ns) in batch {
                lru.insert_binary(key, size, mtime_ns, dw.id, pre_reset);
            }
        }
    }

    pub(crate) fn put_binary_batch_for_walk(
        &self,
        dw: &Arc<DirWatcher>,
        pre_reset: u64,
        pre_mut: u64,
        items: Vec<(PathBuf, u64, u128)>,
    ) {
        self.put_binary_batch_inner(items, Some((dw, pre_reset, pre_mut)));
    }

    fn put_binary_batch_inner(
        &self,
        items: Vec<(PathBuf, u64, u128)>,
        walk_guard: Option<(&Arc<DirWatcher>, u64, u64)>,
    ) {
        if !self.is_enabled() || items.is_empty() {
            return;
        }
        if let Some((wdw, pr, pm)) = walk_guard {
            if !wdw.is_unchanged(pr, pm) {
                return;
            }
        }
        let watchers_snap = self.snapshot_active_watchers();
        if watchers_snap.is_empty() {
            return;
        }

        struct ValidatedBinaryItem {
            key: String,
            size: u64,
            mtime_ns: u128,
            dw: Arc<DirWatcher>,
            pre_reset: u64,
            pre_mut: u64,
        }

        let (by_shard, any_validated) = Self::validate_batch_sharded(
            items,
            &watchers_snap,
            |(p, size, mtime_ns), snap| {
                if self.path_has_case_sensitive_component(&p) {
                    return None;
                }
                let (idx, key, dw, pre_reset, pre_mut) =
                    Self::validate_batch_path(&p, size, mtime_ns, snap)?;
                Some((
                    idx,
                    ValidatedBinaryItem {
                        key,
                        size,
                        mtime_ns,
                        dw,
                        pre_reset,
                        pre_mut,
                    },
                ))
            },
        );

        if !any_validated {
            return;
        }
        for (shard, batch) in self.contents.iter().zip(by_shard) {
            if batch.is_empty() {
                continue;
            }
            if let Some((wdw, pr, pm)) = walk_guard {
                if !wdw.is_unchanged(pr, pm) {
                    return;
                }
            }
            let mut lru = shard.lru.write();
            if let Some((wdw, pr, pm)) = walk_guard {
                if !wdw.is_unchanged(pr, pm) {
                    return;
                }
            }
            for item in batch {
                if item.dw.is_unchanged(item.pre_reset, item.pre_mut) {
                    lru.insert_binary(
                        item.key,
                        item.size,
                        item.mtime_ns,
                        item.dw.id,
                        item.pre_reset,
                    );
                }
            }
        }
    }

    pub fn stats_summary(&self) -> (usize, usize, usize, u64, u64) {
        let (tree_count, entry_count) = {
            let trees = self.trees.map.read();
            let tc = trees.len();
            let ec: usize = trees.values().map(|r| r.entries.len()).sum();
            (tc, ec)
        };
        let mut hits = self.trees.hits.load(Ordering::Relaxed);
        let mut misses = self.trees.misses.load(Ordering::Relaxed);
        let mut lru_bytes = 0usize;
        for shard in self.contents.iter() {
            lru_bytes = lru_bytes.saturating_add(shard.lru.read().total_bytes);
            hits = hits.saturating_add(shard.hits.load(Ordering::Relaxed));
            misses = misses.saturating_add(shard.misses.load(Ordering::Relaxed));
        }
        (tree_count, entry_count, lru_bytes, hits, misses)
    }
}

fn remove_content_under_shards(shards: &[ContentShard; CACHE_SHARD_COUNT], prefix: &str) {
    for shard in shards.iter() {
        shard.lru.write().remove_under(prefix);
    }
}

fn apply_invalidation_batch_shards(
    shards: &[ContentShard; CACHE_SHARD_COUNT],
    files: &[String],
    prefixes: &[String],
) {
    let mut by_shard: [Vec<&str>; CACHE_SHARD_COUNT] = std::array::from_fn(|_| Vec::new());
    for f in files {
        by_shard[content_shard_index(f)].push(f.as_str());
    }
    let has_prefixes = !prefixes.is_empty();
    for (shard, shard_files) in shards.iter().zip(by_shard.iter()) {
        if shard_files.is_empty() && !has_prefixes {
            continue;
        }
        shard
            .lru
            .write()
            .apply_invalidation_batch(shard_files, prefixes);
    }
}

struct WatcherExitGuard {
    active: Arc<AtomicBool>,
    reset_ep: Arc<AtomicU64>,
    mut_seq: Arc<AtomicU64>,
    settled_seq: Arc<AtomicU64>,
    tree_ep: Arc<AtomicU64>,
    root: PathBuf,
    contents: Arc<[ContentShard; CACHE_SHARD_COUNT]>,
}

impl Drop for WatcherExitGuard {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        self.reset_ep.fetch_add(1, Ordering::AcqRel);
        self.mut_seq.fetch_add(1, Ordering::AcqRel);
        self.tree_ep.fetch_add(1, Ordering::AcqRel);
        remove_content_under_shards(&self.contents, &lru_key(&self.root));
        self.settled_seq.fetch_add(1, Ordering::AcqRel);
    }
}

struct OverlappedIoGuard<'a> {
    dir: HANDLE,
    ov: Box<OVERLAPPED>,
    buf: &'a mut [u32],
    pending: bool,
}

impl<'a> OverlappedIoGuard<'a> {
    fn new(dir: HANDLE, event: HANDLE, buf: &'a mut [u32]) -> Self {
        let mut ov: Box<OVERLAPPED> = Box::new(unsafe { std::mem::zeroed() });
        ov.hEvent = event;
        Self {
            dir,
            ov,
            buf,
            pending: false,
        }
    }

    fn complete(mut self) -> (i32, u32) {
        let mut returned: u32 = 0;
        let got = unsafe { GetOverlappedResult(self.dir, self.ov.as_ref(), &mut returned, 1) };
        self.pending = false;
        (got, returned)
    }
}

impl Drop for OverlappedIoGuard<'_> {
    fn drop(&mut self) {
        if self.pending {
            unsafe {
                CancelIoEx(self.dir, self.ov.as_ref());
                let mut dummy: u32 = 0;
                GetOverlappedResult(self.dir, self.ov.as_ref(), &mut dummy, 1);
            }
            self.pending = false;
        }
    }
}

fn mark_trees_dirty_for_keys(
    trees_map: &RwLock<HashMap<TreeKey, Arc<TreeRecord>>>,
    keys: &[String],
) {
    if keys.is_empty() {
        return;
    }
    let trees = trees_map.read();
    for rec in trees.values() {
        if let Some(ref idx) = *rec.trigram_index.read() {
            idx.mark_dirty_lkeys(keys);
        }
    }
}

fn spawn_dir_watcher(
    root: PathBuf,
    contents: Arc<[ContentShard; CACHE_SHARD_COUNT]>,
    trees_map: Arc<RwLock<HashMap<TreeKey, Arc<TreeRecord>>>>,
) -> Arc<DirWatcher> {
    let id = NEXT_WATCHER_ID.fetch_add(1, Ordering::Relaxed);
    let active = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let tree_epoch = Arc::new(AtomicU64::new(1));
    let reset_epoch = Arc::new(AtomicU64::new(1));
    let mutation_seq = Arc::new(AtomicU64::new(1));
    let settled_seq = Arc::new(AtomicU64::new(1));

    let wide: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dir_raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    if dir_raw == INVALID_HANDLE_VALUE || dir_raw.is_null() {
        return Arc::new(DirWatcher {
            root,
            directory_id: None,
            io_event: None,
            ping: None,
            rearming: Arc::new(AtomicBool::new(false)),
            id,
            active,
            stop,
            tree_epoch,
            reset_epoch,
            mutation_seq,
            settled_seq,
            stop_event: None,
            thread_handle: Mutex::new(None),
        });
    }
    let dir_handle = Arc::new(OwnedHandle(dir_raw));
    let directory_id = DirectoryId::from_handle(dir_raw);

    let (Ok(io_evt), Ok(stop_evt), Ok(ping_evt)) = (
        create_manual_reset_event(),
        create_manual_reset_event(),
        create_manual_reset_event(),
    ) else {
        return Arc::new(DirWatcher {
            root,
            directory_id: None,
            io_event: None,
            ping: None,
            rearming: Arc::new(AtomicBool::new(false)),
            id,
            active,
            stop,
            tree_epoch,
            reset_epoch,
            mutation_seq,
            settled_seq,
            stop_event: None,
            thread_handle: Mutex::new(None),
        });
    };
    let io_event = Arc::new(io_evt);
    let stop_event = Arc::new(stop_evt);
    let ping = Arc::new(Ping {
        event: ping_evt,
        asked: AtomicU64::new(0),
        answered: AtomicU64::new(0),
    });

    let (ready_tx, ready_rx) = mpsc::sync_channel::<bool>(1);

    let active_t = active.clone();
    let stop_t = stop.clone();
    let tree_ep_t = tree_epoch.clone();
    let reset_ep_t = reset_epoch.clone();
    let mut_seq_t = mutation_seq.clone();
    let settled_seq_t = settled_seq.clone();
    let dir_t = dir_handle.clone();
    let io_t = io_event.clone();
    let rearming = Arc::new(AtomicBool::new(false));
    let rearming_t = rearming.clone();
    let stop_ev_t = stop_event.clone();
    let ping_t = ping.clone();
    let root_t = root.clone();
    let contents_t = contents;
    let trees_t = trees_map;

    let join_handle = thread::spawn(move || {
        let _exit_guard = WatcherExitGuard {
            active: active_t.clone(),
            reset_ep: reset_ep_t.clone(),
            mut_seq: mut_seq_t.clone(),
            settled_seq: settled_seq_t.clone(),
            tree_ep: tree_ep_t.clone(),
            root: root_t.clone(),
            contents: Arc::clone(&contents_t),
        };
        let mut buf = vec![0u32; 16 * 1024]; // 64 KB, 4-byte aligned
        let mut wide_name: Vec<u16> = Vec::with_capacity(256);
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME
            | FILE_NOTIFY_CHANGE_LAST_WRITE
            | FILE_NOTIFY_CHANGE_SIZE;
        let mut armed_sent = false;
        // Searches wait for this thread's answers, so it goes ahead of ordinary work.
        unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL) };

        while !stop_t.load(Ordering::Acquire) {
            rearming_t.store(true, Ordering::Release);
            unsafe {
                ResetEvent(io_t.raw());
            }
            let mut io_guard = OverlappedIoGuard::new(dir_t.raw(), io_t.raw(), &mut buf);
            let buf_len = std::mem::size_of_val(io_guard.buf) as u32;

            let ok = unsafe {
                ReadDirectoryChangesW(
                    io_guard.dir,
                    io_guard.buf.as_mut_ptr() as *mut core::ffi::c_void,
                    buf_len,
                    1,
                    filter,
                    null_mut(),
                    io_guard.ov.as_mut(),
                    None,
                )
            };
            if ok != 0 {
                io_guard.pending = true;
            } else {
                let err = unsafe { GetLastError() };
                if err == ERROR_IO_PENDING {
                    io_guard.pending = true;
                } else if err == ERROR_NOTIFY_ENUM_DIR {
                    drop(io_guard);
                    tree_ep_t.fetch_add(1, Ordering::AcqRel);
                    reset_ep_t.fetch_add(1, Ordering::AcqRel);
                    mut_seq_t.fetch_add(1, Ordering::AcqRel);
                    remove_content_under_shards(&contents_t, &lru_key(&root_t));
                    settled_seq_t.fetch_add(1, Ordering::AcqRel);
                    continue;
                } else {
                    if !armed_sent {
                        let _ = ready_tx.send(false);
                    }
                    break;
                }
            }
            rearming_t.store(false, Ordering::Release);
            if !armed_sent {
                armed_sent = true;
                active_t.store(true, Ordering::Release);
                let _ = ready_tx.send(true);
            }

            let handles = [io_t.raw(), stop_ev_t.raw(), ping_t.event.raw()];
            let wait_res = loop {
                match unsafe { WaitForMultipleObjects(3, handles.as_ptr(), 0, INFINITE) } {
                    r if r == WAIT_OBJECT_0 + 2 => ping_t.answer_unless_changed(io_t.raw()),
                    r => break r,
                }
            };
            if wait_res != WAIT_OBJECT_0 || stop_t.load(Ordering::Acquire) {
                break;
            }

            let (got, returned) = io_guard.complete();
            if stop_t.load(Ordering::Acquire) {
                break;
            }
            if got == 0 {
                if unsafe { GetLastError() } == ERROR_NOTIFY_ENUM_DIR {
                    tree_ep_t.fetch_add(1, Ordering::AcqRel);
                    reset_ep_t.fetch_add(1, Ordering::AcqRel);
                    mut_seq_t.fetch_add(1, Ordering::AcqRel);
                    remove_content_under_shards(&contents_t, &lru_key(&root_t));
                    settled_seq_t.fetch_add(1, Ordering::AcqRel);
                    continue;
                }
                break;
            }
            if returned == 0 {
                tree_ep_t.fetch_add(1, Ordering::AcqRel);
                reset_ep_t.fetch_add(1, Ordering::AcqRel);
                mut_seq_t.fetch_add(1, Ordering::AcqRel);
                remove_content_under_shards(&contents_t, &lru_key(&root_t));
                settled_seq_t.fetch_add(1, Ordering::AcqRel);
                continue;
            }

            let ret_len = (returned as usize).min(std::mem::size_of_val(buf.as_slice()));
            let buf_bytes =
                unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, ret_len) };

            let mut offset = 0usize;
            let mut structural_change = false;
            let mut modified_keys: Vec<String> = Vec::new();
            let mut prefix_keys: Vec<String> = Vec::new();
            loop {
                if offset.saturating_add(12) > ret_len {
                    break;
                }
                let next_entry =
                    u32::from_le_bytes(buf_bytes[offset..offset + 4].try_into().unwrap()) as usize;
                let action =
                    u32::from_le_bytes(buf_bytes[offset + 4..offset + 8].try_into().unwrap());
                let name_len =
                    u32::from_le_bytes(buf_bytes[offset + 8..offset + 12].try_into().unwrap())
                        as usize;
                let name_start = offset + 12;
                let name_end = name_start.saturating_add(name_len);
                if name_end > ret_len {
                    break;
                }
                wide_name.clear();
                for chunk in buf_bytes[name_start..name_end].as_chunks::<2>().0 {
                    wide_name.push(u16::from_le_bytes([chunk[0], chunk[1]]));
                }
                let rel = OsString::from_wide(&wide_name);
                let full_changed = root_t.join(&rel);
                let rel_lower = rel.to_string_lossy().to_ascii_lowercase();
                // NTFS fires `FILE_ACTION_MODIFIED` on plain parent directories when flushing
                // deferred directory mtimes on first open/close; skip benign directory mtime
                // flushes so they do not spuriously invalidate concurrent cold walks.
                let is_benign_dir_mtime = action == FILE_ACTION_MODIFIED
                    && !rel_lower.ends_with(".gitignore")
                    && !rel_lower.ends_with(".ignore")
                    && fs::symlink_metadata(&full_changed)
                        .is_ok_and(|m| m.is_dir() && (m.file_attributes() & 0x0400) == 0);
                if !is_benign_dir_mtime {
                    let raw_key = lru_key(&full_changed);
                    let skip_canon =
                        action == FILE_ACTION_REMOVED || action == FILE_ACTION_RENAMED_OLD_NAME;
                    let canon_key = if skip_canon {
                        None
                    } else {
                        let ck = lru_key(&canonical_key(&full_changed));
                        (ck != raw_key).then_some(ck)
                    };
                    if action == FILE_ACTION_MODIFIED {
                        modified_keys.push(raw_key);
                        if let Some(ck) = canon_key {
                            modified_keys.push(ck);
                        }
                    } else {
                        prefix_keys.push(raw_key);
                        if let Some(ck) = canon_key {
                            prefix_keys.push(ck);
                        }
                    }

                    if action != FILE_ACTION_MODIFIED
                        || rel_lower.ends_with(".gitignore")
                        || rel_lower.ends_with(".ignore")
                        || is_git_info_exclude(&full_changed)
                    {
                        structural_change = true;
                    }
                }

                if next_entry == 0 {
                    break;
                }
                if next_entry < 12 || offset.saturating_add(next_entry) > ret_len {
                    break;
                }
                offset += next_entry;
            }

            if !modified_keys.is_empty() || !prefix_keys.is_empty() {
                mut_seq_t.fetch_add(1, Ordering::AcqRel);
            }
            if structural_change {
                tree_ep_t.fetch_add(1, Ordering::AcqRel);
            }
            if !modified_keys.is_empty() || !prefix_keys.is_empty() {
                modified_keys.sort();
                modified_keys.dedup();
                prefix_keys.sort();
                prefix_keys.dedup();
                apply_invalidation_batch_shards(&contents_t, &modified_keys, &prefix_keys);
                mark_trees_dirty_for_keys(&trees_t, &modified_keys);
                settled_seq_t.fetch_add(1, Ordering::AcqRel);
            }
        }
    });

    let _ = ready_rx.recv_timeout(Duration::from_millis(500));

    Arc::new(DirWatcher {
        root,
        directory_id,
        io_event: Some(io_event),
        ping: Some(ping),
        rearming,
        id,
        active,
        stop,
        tree_epoch,
        reset_epoch,
        mutation_seq,
        settled_seq,
        stop_event: Some(stop_event),
        thread_handle: Mutex::new(Some(join_handle)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_invalidates_synchronously_and_via_watcher() {
        let base = std::env::temp_dir().join(format!("fastsh_wcache_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let file = base.join("sample.txt");
        fs::write(&file, "v1\n").unwrap();

        let cache = global();
        assert!(cache.is_enabled());
        let d1 = cache.read_file_verified(&file).unwrap();
        assert_eq!(&*d1, b"v1\n");

        fs::write(&file, "v2_updated\n").unwrap();
        let d2 = cache.read_file_verified(&file).unwrap();
        assert_eq!(&*d2, b"v2_updated\n");

        cache.unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn lru_key_normalizes_unc_and_lru_evicts_old_entries() {
        assert_eq!(
            lru_key(Path::new(r"\\?\UNC\Server\Share\Repo\File.RS")),
            r"\\server\share\repo\file.rs"
        );
        assert_eq!(
            lru_key(Path::new(r"\\?\F:\Repos\Fastsh\SRC\Main.rs")),
            r"f:\repos\fastsh\src\main.rs"
        );
        assert_eq!(
            lru_key(Path::new(r"F:\Repos\Fastsh\.\SRC\Main.rs")),
            r"f:\repos\fastsh\src\main.rs"
        );
        assert_eq!(lru_key(Path::new(r"C:\")), r"c:\");

        let mut lru = ContentLru::new(10);
        lru.insert("a".into(), 1, 0, 1, 1, Arc::new(vec![1; 6]));
        lru.insert("b".into(), 1, 0, 1, 1, Arc::new(vec![2; 6]));
        // 'a' should be evicted because max_bytes is 10
        assert!(lru.get_if_matching("a", 1, 0).is_none());
        assert!(lru.get_if_matching("b", 1, 0).is_some());
    }

    #[test]
    fn stale_walk_epoch_rejects_outdated_tree_snapshot() {
        let base = std::env::temp_dir().join(format!("fastsh_wcache_epoch_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let f = base.join("a.txt");
        fs::write(&f, "hello\n").unwrap();

        let cache = global();
        let ticket = cache.begin_watched_walk(&base).unwrap();
        // Bump tree_epoch via synchronous tree mutation before stale walk commits
        cache.invalidate_tree(&base);
        cache.put_tree(
            &base,
            false,
            false,
            None,
            vec![CachedFileEntry {
                abs_path: f.clone(),
                rel_path: "a.txt".into(),
                file_name: "a.txt".into(),
                ext_lower: "txt".into(),
                is_dir: false,
                is_file: true,
                is_symlink: false,
            }],
            0,
            Some(ticket),
        );
        assert!(cache.get_tree(&base, false, false, None).is_none());

        cache.unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn directory_delete_and_rename_evict_cached_children() {
        let base = std::env::temp_dir().join(format!("fastsh_wcache_dir_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sub = base.join("nested");
        fs::create_dir_all(&sub).unwrap();
        let child = sub.join("leaf.txt");
        fs::write(&child, "cached_payload\n").unwrap();

        let cache = global();
        let _ = cache.begin_watched_walk(&base);
        let d1 = cache.read_file_for_watched_walk(&child).unwrap();
        assert_eq!(&*d1, b"cached_payload\n");

        // Remove child directory directly and wait briefly for ReadDirectoryChangesW event
        fs::remove_dir_all(&sub).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if !cache.contains_cached_path(&child) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            !cache.contains_cached_path(&child),
            "stale child remained in content LRU after directory deletion"
        );

        cache.unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn get_unchecked_never_serves_unwatched_and_cat_edit_rg_never_serves_stale() {
        let base = std::env::temp_dir().join(format!("fastsh_wcache_catedit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let file = base.join("note.txt");
        fs::write(&file, "version_one\n").unwrap();

        let cache = global();
        let v1 = cache.read_file_verified(&file).unwrap();
        assert_eq!(&*v1, b"version_one\n");

        // Unwatched entry (watcher_id == 0) must NEVER be served from get_unchecked.
        let key = lru_key(&canonical_key(&file));
        assert!(cache.get_unchecked_for_test(&key).is_none());

        // External edit changes size & mtime.
        fs::write(&file, "version_two_modified\n").unwrap();
        let _ = cache.begin_watched_walk(&base).unwrap();
        let v2_walk = cache.read_file_for_watched_walk(&file).unwrap();
        assert_eq!(&*v2_walk, b"version_two_modified\n");
        let v2_cached = cache.get_cached_bytes(&file).unwrap();
        assert_eq!(&*v2_cached, b"version_two_modified\n");

        cache.unwatch_root(&base);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn content_epoch_rejects_stale_batch_and_clock_lru_evicts_cold_before_hot() {
        let base = std::env::temp_dir().join(format!("fastsh_wcache_epbatch_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let file = base.join("data.txt");
        fs::write(&file, "fresh_on_disk\n").unwrap();

        let cache = global();
        let (dw, _) = cache.begin_watched_walk(&base).unwrap();
        let old_meta = fs::metadata(&file).unwrap();
        let (old_sz, old_mt) = metadata_sig(&old_meta);

        // Mutate file on disk so batch metadata is stale.
        fs::write(&file, "newer_content_different_len\n").unwrap();
        dw.mutation_seq.fetch_add(1, Ordering::AcqRel);
        cache.put_file_bytes_batch(vec![(
            file.clone(),
            old_sz,
            old_mt,
            Arc::new(b"stale_bytes\n".to_vec()),
        )]);

        assert!(
            cache.get_cached_bytes(&file).is_none(),
            "stale put_file_bytes_batch item must not be inserted"
        );

        // Test Clock / Second-Chance LRU: hot 'a' survives over cold 'b'.
        let mut lru = ContentLru::new(12);
        lru.insert("a".into(), 1, 0, 1, 1, Arc::new(vec![1; 5]));
        lru.insert("b".into(), 1, 0, 1, 1, Arc::new(vec![2; 5]));
        // Touch 'a' so its clock reference bit is set.
        assert!(lru.get_checked_watched("a", 1, 1).is_some());
        // Insert 'c' (5 bytes) -> total 15 > 12 -> 'a' gets second chance, 'b' is evicted!
        lru.insert("c".into(), 1, 0, 1, 1, Arc::new(vec![3; 5]));
        assert!(lru.get_checked_watched("a", 1, 1).is_some());
        assert!(lru.get_checked_watched("b", 1, 1).is_none());
        assert!(lru.get_checked_watched("c", 1, 1).is_some());

        // BTreeMap prefix removal must not touch sibling prefixes (`dir` vs `dir2`).
        lru.insert(r"c:\repo\dir\a.txt".into(), 1, 0, 1, 1, Arc::new(vec![1; 2]));
        lru.insert(r"c:\repo\dir2\b.txt".into(), 1, 0, 1, 1, Arc::new(vec![2; 2]));
        lru.remove_under(r"c:\repo\dir");
        assert!(lru.get_checked_watched(r"c:\repo\dir\a.txt", 1, 1).is_none());
        assert!(lru.get_checked_watched(r"c:\repo\dir2\b.txt", 1, 1).is_some());

        cache.unwatch_root(&base);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn canonical_key_resolves_post_unlink_and_junctions_skip_unchecked_cache() {
        let base = std::env::temp_dir().join(format!("fastsh_wcache_junc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_dir = base.join("real");
        let outside_dir = base.join("outside");
        let link_dir = real_dir.join("junc");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        let target_file = outside_dir.join("secret.txt");
        fs::write(&target_file, "outside_v1\n").unwrap();

        // Create an NTFS junction real\junc -> outside
        let status = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link_dir)
            .arg(&outside_dir)
            .output()
            .unwrap();
        assert!(status.status.success(), "mklink /J failed: {:?}", status);

        let cache = global();
        let _ = cache.begin_watched_walk(&real_dir).unwrap();
        let via_junction = link_dir.join("secret.txt");
        let bytes = cache.read_file_for_watched_walk(&via_junction).unwrap();
        assert_eq!(&*bytes, b"outside_v1\n");

        // Because the junction escapes `real_dir`, it must NOT be trusted unchecked under `real_dir`.
        let key = lru_key(&canonical_key(&via_junction));
        assert!(cache.get_unchecked_for_test(&key).is_none());
        // Direct junction reparse point itself must also return None on get_cached_bytes.
        assert!(cache.get_cached_bytes(&link_dir).is_none());

        // Post-unlink canonical_key test: delete a file via a non-canonical `..` path and verify
        // canonical_key still matches the canonical key in ContentLru.
        let sub = real_dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let tracked = sub.join("gone.txt");
        fs::write(&tracked, "bye\n").unwrap();
        let _ = cache.read_file_verified(&tracked).unwrap();
        let non_canon = real_dir.join("sub").join("..").join("sub").join("gone.txt");
        fs::remove_file(&tracked).unwrap();
        cache.invalidate_file_mutation(&non_canon, true);
        assert!(cache.get_cached_bytes(&tracked).is_none());

        // unwatch_root must join watcher thread cleanly so immediate dir removal succeeds.
        cache.unwatch_root(&real_dir);
        let _ = std::process::Command::new("cmd")
            .args(["/d", "/c", "rmdir"])
            .arg(&link_dir)
            .output();
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn saturating_clock_survives_multi_cache_cold_scan_and_decays_when_cold() {
        let mut lru = ContentLru::new(16 * 1024);
        let payload = Arc::new(vec![b'h'; 1024]);
        for h in 0..4usize {
            lru.insert(format!("hot_{h}"), 1024, 1, 1, 1, payload.clone());
            // Saturate usage count to MAX_CLOCK_REF (3)
            for _ in 0..MAX_CLOCK_REF {
                assert!(lru.get_checked_watched(&format!("hot_{h}"), 1, 1).is_some());
            }
        }

        // Sweep 2 full cache capacities (32 * 1 KiB cold entries) without re-touching hot entries.
        // 1-bit CLOCK evicts them on scan 1; saturating CLOCK (cap 3) keeps all 4 hot entries alive.
        for round in 0..2usize {
            for c in 0..16usize {
                lru.insert(
                    format!("cold_{round}_{c}"),
                    1024,
                    1,
                    1,
                    1,
                    Arc::new(vec![b'c'; 1024]),
                );
            }
        }
        for h in 0..4usize {
            assert!(
                lru.contains_key(&format!("hot_{h}")),
                "hot_{h} should survive 2 full-cache cold scans"
            );
        }

        // Continue cold pressure without touching hot_0..hot_3: ref_count decays 3 -> 2 -> 1 -> 0 -> evict
        for c in 0..32usize {
            lru.insert(
                format!("cold_decay_{c}"),
                1024,
                1,
                1,
                1,
                Arc::new(vec![b'd'; 1024]),
            );
        }
        for h in 0..4usize {
            assert!(
                !lru.contains_key(&format!("hot_{h}")),
                "idle hot_{h} should eventually evict after usage count decays"
            );
        }
        assert!(lru.total_bytes <= 16 * 1024);
    }

    #[test]
    fn oversized_and_binary_growth_evict_stale_cached_entry() {
        // 1. Unit-level ContentLru::insert eviction when an existing key grows oversized
        let mut lru = ContentLru::new(16);
        lru.insert("growing".into(), 8, 1, 1, 1, Arc::new(vec![1; 8]));
        assert!(lru.contains_key("growing"));
        assert_eq!(lru.total_bytes, 8);
        lru.insert("growing".into(), 32, 2, 1, 1, Arc::new(vec![2; 32]));
        assert!(!lru.contains_key("growing"));
        assert_eq!(lru.total_bytes, 0);

        // 2. Live cache eviction across read_file_verified & read_file_for_watched_walk
        let base = std::env::temp_dir().join(format!("fastsh_wcache_grow_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);

        let f_big = base.join("grows.txt");
        fs::write(&f_big, "small_v1\n").unwrap();
        assert_eq!(&*cache.read_file_verified(&f_big).unwrap(), b"small_v1\n");
        assert!(cache.get_cached_bytes(&f_big).is_some());

        // Overwrite with >512 KiB file: read_file_verified must evict the stale 9-byte cached entry
        let big_payload = vec![b'z'; MAX_SINGLE_CACHED_FILE_BYTES + 128];
        fs::write(&f_big, &big_payload).unwrap();
        assert_eq!(cache.read_file_verified(&f_big).unwrap().len(), big_payload.len());
        assert!(
            cache.get_cached_bytes(&f_big).is_none(),
            "stale small entry remained after file grew past MAX_SINGLE_CACHED_FILE_BYTES"
        );

        // Now test binary rewrite under a watched walk
        let f_bin = base.join("turns_bin.txt");
        fs::write(&f_bin, "text_v1\n").unwrap();
        let (dw, _) = cache.begin_watched_walk(&base).unwrap();
        assert_eq!(&*cache.read_file_for_watched_walk(&f_bin).unwrap(), b"text_v1\n");
        assert!(cache.get_cached_bytes(&f_bin).is_some());

        // Overwrite with binary bytes containing NUL; watcher invalidation is
        // async, so wait (bounded) for settled_seq AFTER eviction completes.
        let seq_before = dw.settled_seq.load(Ordering::Acquire);
        fs::write(&f_bin, [0u8, 1, 2, 3]).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while dw.settled_seq.load(Ordering::Acquire) == seq_before
            && std::time::Instant::now() < deadline
        {
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            dw.settled_seq.load(Ordering::Acquire) != seq_before,
            "watcher did not invalidate after binary rewrite"
        );
        let bin_read = cache.read_file_for_watched_walk(&f_bin).unwrap();
        assert_eq!(&*bin_read, &[0u8, 1, 2, 3]);
        assert!(
            cache.get_cached_bytes(&f_bin).is_none(),
            "stale text entry remained after file turned binary"
        );

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn lkey_prefix_matching_and_shard_distribution_edge_cases() {
        use std::collections::HashSet;

        // Prefix isolation: sibling dirs, UNC shares, drive root vs non-root
        assert!(lkey_is_under(r"c:\repo\dir\a.rs", r"c:\repo\dir", r"c:\repo\dir\"));
        assert!(!lkey_is_under(r"c:\repo\dir2\b.rs", r"c:\repo\dir", r"c:\repo\dir\"));
        assert!(lkey_is_under(r"\\server\share\x", r"\\server\share", r"\\server\share\"));
        assert!(!lkey_is_under(r"\\server\share2\x", r"\\server\share", r"\\server\share\"));
        assert!(lkey_is_under(r"c:\foo\bar", "c:", r"c:\"));
        assert!(!lkey_is_under(r"d:\foo\bar", "c:", r"c:\"));
        assert!(!lkey_is_under("c:rel", "c:", r"c:\"));

        // Shard distribution + normalization consistency
        let shards: HashSet<usize> = (0..64usize)
            .map(|i| content_shard_index(&lru_key(Path::new(&format!(r"C:\repo\src\mod_{i}.rs")))))
            .collect();
        assert!(
            shards.len() >= 8,
            "expected paths to spread across shards, got {}",
            shards.len()
        );

        let k1 = lru_key(Path::new("C:/Repo/SRC/Main.RS"));
        let k2 = lru_key(Path::new(r"\\?\c:\repo\src\main.rs"));
        assert_eq!(content_shard_index(&k1), content_shard_index(&k2));
    }

    #[test]
    fn sharded_cache_handles_16_thread_concurrent_access() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_wcache_concurrent_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let mut files = Vec::new();
        for i in 0..32usize {
            let p = base.join(format!("file_{i:02}.rs"));
            fs::write(&p, format!("pub const V_{i}: usize = {i};\n")).unwrap();
            files.push(p);
        }

        let cache = Arc::new(WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES));
        let ticket = cache.begin_watched_walk(&base).unwrap();
        cache.put_tree(
            &base,
            false,
            false,
            None,
            files
                .iter()
                .enumerate()
                .map(|(i, p)| CachedFileEntry {
                    abs_path: p.clone(),
                    rel_path: format!("file_{i:02}.rs"),
                    file_name: format!("file_{i:02}.rs"),
                    ext_lower: "rs".into(),
                    is_dir: false,
                    is_file: true,
                    is_symlink: false,
                })
                .collect(),
            0,
            Some(ticket),
        );

        let files = Arc::new(files);
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let mut handles = Vec::new();
        for tid in 0..16usize {
            let c = cache.clone();
            let fs_list = files.clone();
            let b = barrier.clone();
            let root = base.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                for iter in 0..200usize {
                    let idx = (tid * 7 + iter) % fs_list.len();
                    let path = &fs_list[idx];
                    match iter % 5 {
                        0 => {
                            let bytes = c.read_file_verified(path).unwrap();
                            assert!(!bytes.is_empty());
                        }
                        1 => {
                            let _ = c.get_cached_bytes(path);
                        }
                        2 => {
                            let _ = c.get_tree(&root, false, false, None);
                        }
                        3 => {
                            if let Ok(meta) = fs::metadata(path) {
                                let (sz, mt) = metadata_sig(&meta);
                                if let Ok(raw) = fs::read(path) {
                                    c.put_file_bytes_batch(vec![(
                                        path.clone(),
                                        sz,
                                        mt,
                                        Arc::new(raw),
                                    )]);
                                }
                            }
                        }
                        _ => {
                            c.invalidate_file_mutation(path, false);
                        }
                    }
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        let (_, _, _, hits, misses) = cache.stats_summary();
        assert!(hits + misses > 0);

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn binary_negative_cache_skips_reopen_respects_epoch_and_utf16_bom_is_text() {
        assert!(!is_binary_sample(b"\xFF\xFEh\x00e\x00l\x00l\x00o\x00"));
        assert!(!is_binary_sample(b"\xFE\xFF\x00h\x00e\x00l\x00l\x00o"));
        assert!(is_binary_sample(b"abc\x00def"));
        assert!(!is_binary_sample(b"plain utf8 text\n"));

        let base = std::env::temp_dir().join(format!(
            "fastsh_wcache_bincache_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let small_bin = base.join("small.bin");
        fs::write(&small_bin, b"ELF\x00\x01\x02\x03").unwrap();
        let big_bin = base.join("big.bin");
        let mut big_bytes = vec![0xAAu8; MAX_SINGLE_CACHED_FILE_BYTES + 1024];
        big_bytes[12] = 0;
        fs::write(&big_bin, &big_bytes).unwrap();
        let utf16_file = base.join("u16.txt");
        fs::write(&utf16_file, b"\xFF\xFEh\x00e\x00l\x00l\x00o\x00").unwrap();

        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let _ = cache.begin_watched_walk(&base).unwrap();

        // First probe caches binary sentinels; UTF-16 BOM caches as text Bytes
        assert!(matches!(
            cache.read_or_probe_for_search(&small_bin, false).unwrap(),
            SearchReadResult::SkipBinary
        ));
        assert!(matches!(
            cache.read_or_probe_for_search(&big_bin, false).unwrap(),
            SearchReadResult::SkipBinary
        ));
        assert!(matches!(
            cache.read_or_probe_for_search(&utf16_file, false).unwrap(),
            SearchReadResult::Bytes(_)
        ));
        // Text readers must NEVER receive 0-byte sentinel
        assert!(cache.get_cached_bytes(&small_bin).is_none());
        assert!(cache.get_cached_bytes(&big_bin).is_none());

        // Second search lookup hits binary negative cache cleanly; `text_mode = true` still reads bytes
        let (_, _, _, hits_before, _) = cache.stats_summary();
        assert!(matches!(
            cache.read_or_probe_for_search(&small_bin, false).unwrap(),
            SearchReadResult::SkipBinary
        ));
        assert!(matches!(
            cache.read_or_probe_for_search(&big_bin, false).unwrap(),
            SearchReadResult::SkipBinary
        ));
        let (_, _, _, hits_after, _) = cache.stats_summary();
        assert!(hits_after >= hits_before + 2);
        assert!(matches!(
            cache.read_or_probe_for_search(&small_bin, true).unwrap(),
            SearchReadResult::Bytes(b) if &*b == b"ELF\x00\x01\x02\x03"
        ));

        // Overwrite binary file with text + invalidate: search immediately reads new text
        fs::write(&small_bin, "now_plain_text\n").unwrap();
        cache.invalidate_file_mutation(&small_bin, false);
        assert!(matches!(
            cache.read_or_probe_for_search(&small_bin, false).unwrap(),
            SearchReadResult::Bytes(b) if &*b == b"now_plain_text\n"
        ));

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn singleflight_get_or_lead_tree_coalesces_waiters_and_respects_abort() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_wcache_singleflight_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let f = base.join("a.txt");
        fs::write(&f, "hello\n").unwrap();

        let cache = Arc::new(WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES));
        let guard = match cache.get_or_lead_tree(&base, false, false, None, None) {
            TreeLookup::Lead(g) => g,
            _ => panic!("first caller should become singleflight leader"),
        };

        // An aborted waiter exits promptly with Bypass rather than stalling
        let aborted_flag = AtomicBool::new(true);
        assert!(matches!(
            cache.get_or_lead_tree(&base, false, false, None, Some(&aborted_flag)),
            TreeLookup::Bypass
        ));

        // Normal waiter blocks on leader, then wakes up with Hit after put_tree + drop(guard)
        let c2 = cache.clone();
        let b2 = base.clone();
        let waiter = thread::spawn(move || {
            matches!(
                c2.get_or_lead_tree(&b2, false, false, None, None),
                TreeLookup::Hit(rec) if rec.entries.len() == 1
            )
        });

        thread::sleep(Duration::from_millis(30));
        let ticket = cache.begin_watched_walk(&base).unwrap();
        cache.put_tree(
            &base,
            false,
            false,
            None,
            vec![CachedFileEntry {
                abs_path: f,
                rel_path: "a.txt".into(),
                file_name: "a.txt".into(),
                ext_lower: "txt".into(),
                is_dir: false,
                is_file: true,
                is_symlink: false,
            }],
            0,
            Some(ticket),
        );
        drop(guard);

        assert!(waiter.join().unwrap());
        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oversized_file_reads_full_content_without_caching() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_wcache_oversized_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let file = base.join("oversized.txt");
        let payload: Vec<u8> = (0..(MAX_SINGLE_CACHED_FILE_BYTES + 4096))
            .map(|i| b'a' + (i % 26) as u8)
            .collect();
        fs::write(&file, &payload).unwrap();

        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let canon = canonical_key(&file);
        let d_verified = cache.read_file_verified(&file).unwrap();
        assert_eq!(&*d_verified, payload.as_slice());
        assert!(
            !cache.contains_cached_path(&canon) && cache.get_cached_bytes(&file).is_none(),
            "oversized file must not enter LRU cache via read_file_verified"
        );

        let _ = cache.begin_watched_walk(&base).unwrap();
        let d_walk = cache.read_file_for_watched_walk(&file).unwrap();
        assert_eq!(&*d_walk, payload.as_slice());
        assert!(
            !cache.contains_cached_path(&canon) && cache.get_cached_bytes(&file).is_none(),
            "oversized file must not enter LRU cache via read_file_for_watched_walk"
        );

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn raw_probe_watched_hit_and_fallback_semantics() {
        let raw = std::env::temp_dir().join(format!("fastsh_wcache_rawprobe_{}", std::process::id()));
        let _ = fs::remove_dir_all(&raw);
        for d in ["sub", "real", "outside"] {
            fs::create_dir_all(raw.join(d)).unwrap();
        }
        fs::write(raw.join("sub/note.txt"), "probe_payload\n").unwrap();
        fs::write(raw.join("plain.txt"), "unwatched_payload\n").unwrap();
        fs::write(raw.join("real/small.bin"), b"ELF\x00\x01\x02\x03").unwrap();
        fs::write(raw.join("outside/secret.txt"), "outside_v1\n").unwrap();
        let junc = raw.join("real").join("junc");
        let st = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junc)
            .arg(raw.join("outside"))
            .output()
            .unwrap();
        assert!(st.status.success(), "mklink /J failed: {:?}", st);
        let base = canonical_key(&raw);
        let note = base.join("sub/note.txt");
        let (plain, bin) = (base.join("plain.txt"), base.join("real/small.bin"));
        let (via, link) = (
            base.join("real").join("junc").join("secret.txt"),
            base.join("real").join("junc"),
        );
        let alias = base.join("sub/../sub/note.txt");
        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let (dw, _) = cache.begin_watched_walk(&base).unwrap();
        assert_eq!(&*cache.read_file_for_watched_walk(&note).unwrap(), b"probe_payload\n");
        assert!(matches!(cache.probe_raw_watched_bytes(&note), Some(b) if &*b == b"probe_payload\n"));
        let (_, _, _, h0, _) = cache.stats_summary();
        assert_eq!(&*cache.get_cached_bytes(&note).unwrap(), b"probe_payload\n");
        assert_eq!(&*cache.read_file_for_watched_walk(&note).unwrap(), b"probe_payload\n");
        assert!(matches!(
            cache.read_or_probe_for_search(&note, false).unwrap(),
            SearchReadResult::Bytes(b) if &*b == b"probe_payload\n"
        ));
        assert!(cache.stats_summary().3 >= h0 + 3);
        assert!(cache.probe_raw_watched_bytes(&alias).is_none());
        assert_eq!(&*cache.get_cached_bytes(&alias).unwrap(), b"probe_payload\n");
        assert!(cache.probe_raw_watched_bytes(Path::new("note.txt")).is_none());
        assert!(cache.get_cached_bytes(Path::new("note.txt")).is_none());
        let _ = cache.read_file_verified(&plain).unwrap();
        assert!(cache.probe_raw_watched_bytes(&plain).is_none());
        assert_eq!(&*cache.get_cached_bytes(&plain).unwrap(), b"unwatched_payload\n");
        assert!(matches!(
            cache.read_or_probe_for_search(&bin, false).unwrap(),
            SearchReadResult::SkipBinary
        ));
        assert!(cache.probe_raw_watched_bytes(&bin).is_none());
        assert!(matches!(
            cache.probe_raw_watched_search(&bin, false),
            Some(SearchReadResult::SkipBinary)
        ));
        assert!(cache.probe_raw_watched_search(&bin, true).is_none());
        assert!(cache.get_cached_bytes(&bin).is_none());
        assert!(matches!(
            cache.read_or_probe_for_search(&bin, true).unwrap(),
            SearchReadResult::Bytes(b) if &*b == b"ELF\x00\x01\x02\x03"
        ));
        assert_eq!(&*cache.read_file_for_watched_walk(&via).unwrap(), b"outside_v1\n");
        assert!(cache.probe_raw_watched_bytes(&via).is_none());
        assert!(cache.get_cached_bytes(&link).is_none());
        dw.reset_epoch.fetch_add(1, Ordering::AcqRel);
        assert!(cache.probe_raw_watched_bytes(&note).is_none());
        assert!(cache.get_cached_bytes(&note).is_none());
        assert_eq!(&*cache.read_file_for_watched_walk(&note).unwrap(), b"probe_payload\n");
        assert!(cache.probe_raw_watched_bytes(&note).is_some());
        cache.invalidate_file_mutation(&note, false);
        assert!(cache.probe_raw_watched_bytes(&note).is_none());
        assert!(cache.get_cached_bytes(&note).is_none());
        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = std::process::Command::new("cmd")
            .args(["/d", "/c", "rmdir"])
            .arg(&link)
            .output();
        let _ = fs::remove_dir_all(&raw);
    }

    #[test]
    fn watched_walk_fast_batch_inserts_and_rejects_stale_epoch() {
        let raw = std::env::temp_dir().join(format!(
            "fastsh_wcache_walk_fast_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&raw);
        fs::create_dir_all(&raw).unwrap();
        let base = canonical_key(&raw);
        let f1 = base.join("a.txt");
        let f2 = base.join("b.bin");
        fs::write(&f1, b"fast_walk_ok\n").unwrap();
        fs::write(&f2, b"ELF\x00\x01\x02").unwrap();

        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let (dw, _) = cache.begin_watched_walk(&base).unwrap();
        let (reset_ep, mut_seq) = dw.snapshot_epochs();
        let (s1, m1) = metadata_sig(&fs::metadata(&f1).unwrap());
        let (s2, m2) = metadata_sig(&fs::metadata(&f2).unwrap());

        // Stale epoch/seq is rejected cleanly without polluting LRU
        cache.put_watched_walk_bytes_batch(
            &dw,
            reset_ep + 99,
            mut_seq,
            vec![(f1.clone(), s1, m1, Arc::new(b"stale\n".to_vec()))],
        );
        assert!(cache.probe_raw_watched_bytes(&f1).is_none());
        cache.put_watched_walk_bytes_batch(
            &dw,
            reset_ep,
            mut_seq + 99,
            vec![(f1.clone(), s1, m1, Arc::new(b"stale\n".to_vec()))],
        );
        assert!(cache.probe_raw_watched_bytes(&f1).is_none());

        // Matching epoch/seq inserts text and binary sentinel with zero syscalls
        cache.put_watched_walk_bytes_batch(
            &dw,
            reset_ep,
            mut_seq,
            vec![(f1.clone(), s1, m1, Arc::new(b"fast_walk_ok\n".to_vec()))],
        );
        cache.put_watched_walk_binary_batch(&dw, reset_ep, mut_seq, vec![(f2.clone(), s2, m2)]);

        assert!(matches!(
            cache.probe_raw_watched_bytes(&f1),
            Some(b) if &*b == b"fast_walk_ok\n"
        ));
        assert!(matches!(
            cache.probe_raw_watched_search(&f2, false),
            Some(SearchReadResult::SkipBinary)
        ));

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&raw);
    }

    #[test]
    fn read_file_verified_fast_paths_watched_and_unwatched_and_detects_mutations() {
        let raw = std::env::temp_dir().join(format!(
            "fastsh_wcache_rfv_fast_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&raw);
        fs::create_dir_all(&raw).unwrap();
        let base = canonical_key(&raw);
        let watched_file = base.join("watched.txt");
        let unwatched_file = base.join("unwatched.txt");
        fs::write(&watched_file, "watched_v1\n").unwrap();
        fs::write(&unwatched_file, "unwatched_v1\n").unwrap();

        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let (dw, _) = cache.begin_watched_walk(&base).unwrap();

        // Populate watched entry via watched walk, then read_file_verified hits zero-syscall probe.
        assert_eq!(
            &*cache.read_file_for_watched_walk(&watched_file).unwrap(),
            b"watched_v1\n"
        );
        let (_, _, _, hits_before, _) = cache.stats_summary();
        assert_eq!(
            &*cache.read_file_verified(&watched_file).unwrap(),
            b"watched_v1\n"
        );
        assert!(cache.stats_summary().3 > hits_before);

        // Reset epoch bump invalidates watched fast path; read_file_verified falls back cleanly.
        dw.reset_epoch.fetch_add(1, Ordering::AcqRel);
        fs::write(&watched_file, "watched_v2_longer\n").unwrap();
        assert_eq!(
            &*cache.read_file_verified(&watched_file).unwrap(),
            b"watched_v2_longer\n"
        );

        // Unwatched fast path hits on unchanged metadata and refreshes immediately on disk mutation.
        cache.unwatch_root(&base);
        cache.clear_all();
        assert_eq!(
            &*cache.read_file_verified(&unwatched_file).unwrap(),
            b"unwatched_v1\n"
        );
        let (_, _, _, uh0, _) = cache.stats_summary();
        assert_eq!(
            &*cache.read_file_verified(&unwatched_file).unwrap(),
            b"unwatched_v1\n"
        );
        assert!(cache.stats_summary().3 > uh0);

        fs::write(&unwatched_file, "unwatched_v2_changed\n").unwrap();
        assert_eq!(
            &*cache.read_file_verified(&unwatched_file).unwrap(),
            b"unwatched_v2_changed\n"
        );

        cache.clear_all();
        let _ = fs::remove_dir_all(&raw);
    }

    #[test]
    fn single_file_edit_preserves_zero_syscall_hits_for_sibling_files() {
        let raw_base = std::env::temp_dir().join(format!(
            "fastsh_cache_sibling_hit_{}_{}",
            std::process::id(),
            NEXT_WATCHER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&raw_base);
        fs::create_dir_all(&raw_base).unwrap();
        let base = canonical_key(&raw_base);
        let f_a = base.join("a.txt");
        let f_b = base.join("b.txt");
        fs::write(&f_a, "alpha_v1\n").unwrap();
        fs::write(&f_b, "beta_v1\n").unwrap();

        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let (dw, _) = cache.begin_watched_walk(&base).unwrap();
        let reset_before = dw.reset_epoch.load(Ordering::Acquire);
        let settled_before = dw.settled_seq.load(Ordering::Acquire);

        assert_eq!(&*cache.read_file_for_watched_walk(&f_a).unwrap(), b"alpha_v1\n");
        assert_eq!(&*cache.read_file_for_watched_walk(&f_b).unwrap(), b"beta_v1\n");
        assert!(cache.probe_raw_watched_bytes(&f_a).is_some());
        assert!(cache.probe_raw_watched_bytes(&f_b).is_some());

        // Edit a.txt externally and wait for watcher settled_seq.
        fs::write(&f_a, "alpha_v2\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while dw.settled_seq.load(Ordering::Acquire) == settled_before && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(dw.settled_seq.load(Ordering::Acquire), settled_before);
        // reset_epoch MUST stay unchanged so untouched sibling b.txt remains a zero-syscall hit!
        assert_eq!(dw.reset_epoch.load(Ordering::Acquire), reset_before);
        assert!(
            cache.probe_raw_watched_bytes(&f_a).is_none(),
            "modified file a.txt must be evicted"
        );
        assert!(
            matches!(cache.probe_raw_watched_bytes(&f_b), Some(b) if &*b == b"beta_v1\n"),
            "untouched sibling b.txt must remain a hot zero-syscall hit"
        );

        // Built-in invalidate_file_mutation on a.txt must bump mutation_seq without bumping reset_epoch.
        let mut_before = dw.mutation_seq.load(Ordering::Acquire);
        assert_eq!(&*cache.read_file_for_watched_walk(&f_a).unwrap(), b"alpha_v2\n");
        fs::write(&f_a, "alpha_v3\n").unwrap();
        cache.invalidate_file_mutation(&f_a, false);
        assert_ne!(dw.mutation_seq.load(Ordering::Acquire), mut_before);
        assert_eq!(dw.reset_epoch.load(Ordering::Acquire), reset_before);
        assert!(cache.probe_raw_watched_bytes(&f_a).is_none());
        assert!(matches!(cache.probe_raw_watched_bytes(&f_b), Some(b) if &*b == b"beta_v1\n"));

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn git_info_exclude_is_recognised_by_its_last_three_components_only() {
        for yes in [
            r"C:\repo\.git\info\exclude",
            r"C:\repo\sub\.GIT\Info\EXCLUDE",
            ".git/info/exclude",
        ] {
            assert!(is_git_info_exclude(Path::new(yes)), "{yes}");
        }
        for no in [
            r"C:\repo\.git\info\exclude.lock",
            r"C:\repo\.git\exclude",
            r"C:\repo\info\exclude",
            r"C:\repo\x.git\info\exclude",
            r"C:\repo\.git\info",
            "exclude",
            "",
        ] {
            assert!(!is_git_info_exclude(Path::new(no)), "{no}");
        }
    }

    #[test]
    fn in_place_edit_of_git_info_exclude_drops_cached_trees_but_a_plain_edit_does_not() {
        let raw_base = std::env::temp_dir().join(format!(
            "fastsh_cache_git_exclude_{}_{}",
            std::process::id(),
            NEXT_WATCHER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&raw_base);
        fs::create_dir_all(raw_base.join(".git").join("info")).unwrap();
        let base = canonical_key(&raw_base);
        let exclude = base.join(".git").join("info").join("exclude");
        let plain = base.join("a.txt");
        fs::write(&exclude, "first.log\n").unwrap();
        fs::write(&plain, "v1\n").unwrap();

        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let (dw, _) = cache.begin_watched_walk(&base).unwrap();
        let wait_for_change = |counter: &AtomicU64, before: u64| {
            let deadline = Instant::now() + Duration::from_secs(2);
            while counter.load(Ordering::Acquire) == before && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            counter.load(Ordering::Acquire) != before
        };

        // Control: an in-place edit of an ordinary file is not a structural change.
        let tree_before = dw.tree_epoch.load(Ordering::Acquire);
        let settled_before = dw.settled_seq.load(Ordering::Acquire);
        fs::write(&plain, "v2\n").unwrap();
        assert!(
            wait_for_change(&dw.settled_seq, settled_before),
            "watcher saw the plain edit"
        );
        assert_eq!(dw.tree_epoch.load(Ordering::Acquire), tree_before);

        // The watcher treats an in-place edit of `.git/info/exclude` as structural.
        fs::write(&exclude, "second.log\n").unwrap();
        assert!(
            wait_for_change(&dw.tree_epoch, tree_before),
            "editing .git/info/exclude must bump the tree epoch"
        );

        // So does the synchronous path used by fastsh's own writers.
        let tree_mid = dw.tree_epoch.load(Ordering::Acquire);
        cache.invalidate_file_mutation(&exclude, false);
        assert_ne!(dw.tree_epoch.load(Ordering::Acquire), tree_mid);

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn trigram_index_publication_rejects_concurrent_mutation() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_pub_race_{}_{}",
            std::process::id(),
            NEXT_WATCHER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let f_a = base.join("a.txt");
        fs::write(&f_a, "initial_word\n").unwrap();

        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let (dw, tree_epoch) = cache.begin_watched_walk(&base).unwrap();
        let (pre_reset, pre_mut) = dw.snapshot_epochs();

        let mut scratch = crate::trigram_index::TrigramScratch::new();
        let ext = crate::trigram_index::extract_file_index(
            b"initial_word\n",
            13,
            1,
            1,
            1,
            &mut scratch,
        );
        let idx = Arc::new(crate::trigram_index::WorkspaceTrigramIndex::build(
            std::slice::from_ref(&f_a),
            vec![ext],
            now_unix_ns(),
        ));
        let entry = CachedFileEntry {
            abs_path: f_a.clone(),
            rel_path: "a.txt".to_string(),
            file_name: "a.txt".to_string(),
            ext_lower: "txt".to_string(),
            is_dir: false,
            is_file: true,
            is_symlink: false,
        };

        // Simulate concurrent mutation arriving BEFORE put_tree_with_index acquires trees lock.
        dw.mutation_seq.fetch_add(1, Ordering::AcqRel);
        let published = cache.put_tree_with_index(
            &base,
            false,
            false,
            None,
            vec![entry.clone()],
            0,
            Some((dw.clone(), tree_epoch)),
            Some((pre_reset, pre_mut)),
            Some(idx.clone()),
        );
        assert!(
            !published,
            "cold publication MUST reject stale index when mutation_seq changed"
        );
        let rec = cache.get_tree(&base, false, false, None).unwrap();
        assert!(
            rec.get_trigram_index().is_none(),
            "tree must not expose stale trigram index after concurrent edit"
        );

        // Warm path: snapshot -> concurrent mutation -> set_trigram_index_if_unchanged MUST reject.
        let (dw2, pre_r2, pre_m2) = cache.snapshot_watcher_for_root(&rec.root).unwrap();
        dw2.mutation_seq.fetch_add(1, Ordering::AcqRel);
        assert!(
            !rec.set_trigram_index_if_unchanged(&dw2, pre_r2, pre_m2, idx.clone()),
            "warm publication MUST reject stale index when mutation_seq changed"
        );
        assert!(rec.get_trigram_index().is_none());

        // Without concurrent mutation, warm publication succeeds.
        let (dw3, pre_r3, pre_m3) = cache.snapshot_watcher_for_root(&rec.root).unwrap();
        assert!(rec.set_trigram_index_if_unchanged(&dw3, pre_r3, pre_m3, idx));
        assert!(rec.get_trigram_index().is_some());

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dir_meta_cache_detects_same_size_overwrite_with_restored_mtime() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_dirmeta_{}_{}",
            std::process::id(),
            NEXT_WATCHER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let f = base.join("f.txt");
        fs::write(&f, b"old\n").unwrap();
        let orig_mtime = fs::metadata(&f).unwrap().modified().unwrap();

        let s0 = SharedDirMetaCache::new(&base);
        let mut c0 = DirMetaCache::new(&s0);
        let (chgt0, fid0) = c0.lookup(&f);
        assert_ne!(chgt0, 0, "NTFS ChangeTime must be non-zero");

        // In-place overwrite with exact same byte length (4) + restore original mtime.
        thread::sleep(Duration::from_millis(5));
        {
            let file = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&f)
                .unwrap();
            use std::io::Write;
            let mut w = file;
            w.write_all(b"newx").unwrap();
            w.set_modified(orig_mtime).unwrap();
        }
        let s1 = SharedDirMetaCache::new(&base);
        let mut c1 = DirMetaCache::new(&s1);
        let (chgt1, _fid1) = c1.lookup(&f);
        assert_ne!(
            chgt0, chgt1,
            "NTFS ChangeTime must detect same-size overwrite even when mtime is restored"
        );

        // Atomic rename replacement with restored mtime: FileId changes.
        let tmp_f = base.join("tmp.txt");
        {
            let mut w = fs::File::create(&tmp_f).unwrap();
            use std::io::Write;
            w.write_all(b"new2").unwrap();
            w.set_modified(orig_mtime).unwrap();
        }
        fs::remove_file(&f).unwrap();
        fs::rename(&tmp_f, &f).unwrap();
        let s2 = SharedDirMetaCache::new(&base);
        let mut c2 = DirMetaCache::new(&s2);
        let (chgt2, fid2) = c2.lookup(&f);
        assert!(
            chgt2 != chgt1 || fid2 != fid0,
            "rename replacement must change ChangeTime or FileId"
        );

        // Hard-link detection via open handle (P1 #3).
        let h_file = fs::File::open(&f).unwrap();
        assert_eq!(file_link_count(&h_file), 1);
        drop(h_file);
        let hard = base.join("hard.txt");
        fs::hard_link(&f, &hard).unwrap();
        let h_file2 = fs::File::open(&f).unwrap();
        assert_eq!(file_link_count(&h_file2), 2);
        drop(h_file2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn filter_variants_same_root_preserve_indexed_line_counts() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_filter_variants_{}_{}",
            std::process::id(),
            NEXT_WATCHER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let f_a = canonical_key(&base).join("a.txt");
        fs::write(&f_a, "line1\nline2\n").unwrap();

        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let (dw, tree_epoch) = cache.begin_watched_walk(&base).unwrap();
        let (pre_r, pre_m) = dw.snapshot_epochs();
        let mut scratch = crate::trigram_index::TrigramScratch::new();
        let ext = crate::trigram_index::extract_file_index(
            b"line1\nline2\n",
            12,
            1,
            1,
            1,
            &mut scratch,
        );
        let idx1 = Arc::new(crate::trigram_index::WorkspaceTrigramIndex::build(
            std::slice::from_ref(&f_a),
            vec![ext.clone()],
            now_unix_ns(),
        ));
        let idx2 = Arc::new(crate::trigram_index::WorkspaceTrigramIndex::build(
            std::slice::from_ref(&f_a),
            vec![ext],
            now_unix_ns(),
        ));
        let entry = CachedFileEntry {
            abs_path: f_a.clone(),
            rel_path: "a.txt".to_string(),
            file_name: "a.txt".to_string(),
            ext_lower: "txt".to_string(),
            is_dir: false,
            is_file: true,
            is_symlink: false,
        };
        assert!(cache.put_tree_with_index(
            &base,
            false,
            false,
            None,
            vec![entry.clone()],
            0,
            Some((dw.clone(), tree_epoch)),
            Some((pre_r, pre_m)),
            Some(idx1),
        ));
        assert!(cache.put_tree_with_index(
            &base,
            true, // hidden=true variant of the SAME exact root
            false,
            None,
            vec![entry],
            0,
            Some((dw, tree_epoch)),
            Some((pre_r, pre_m)),
            Some(idx2),
        ));

        assert_eq!(cache.get_cached_line_count(&f_a), Some((2, 12)));
        let batch = cache.batch_get_cached_line_counts(&[Ok(f_a.clone())]);
        assert_eq!(batch, vec![Some((2, 12))]);

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn case_sensitive_dir_bypasses_lowercased_cache() {
        use windows_sys::Win32::Storage::FileSystem::{
            SetFileInformationByHandle, FILE_WRITE_ATTRIBUTES,
        };
        let base = std::env::temp_dir().join(format!(
            "fastsh_cs_dir_{}_{}",
            std::process::id(),
            NEXT_WATCHER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let wide: Vec<u16> = base
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        };
        let mut enabled_cs = false;
        if raw != INVALID_HANDLE_VALUE && !raw.is_null() {
            let h = OwnedHandle(raw);
            let mut flags: u32 = FILE_CS_FLAG_CASE_SENSITIVE_DIR;
            let ok = unsafe {
                SetFileInformationByHandle(
                    h.0,
                    FileCaseSensitiveInfo,
                    std::ptr::addr_of_mut!(flags).cast(),
                    std::mem::size_of::<u32>() as u32,
                )
            };
            enabled_cs = ok != 0 && is_dir_case_sensitive(&base);
        }

        if enabled_cs {
            let upper = base.join("A");
            let lower = base.join("a");
            fs::write(&upper, b"aaa\n").unwrap();
            fs::write(&lower, b"bbbzz").unwrap();
            let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
            assert!(
                cache.begin_watched_walk(&base).is_none(),
                "case-sensitive root must not be watched under lowercased cache keys"
            );
            assert_eq!(&*cache.read_file_verified(&upper).unwrap(), b"aaa\n");
            assert_eq!(&*cache.read_file_verified(&lower).unwrap(), b"bbbzz");
            assert_eq!(&*cache.read_file_verified(&upper).unwrap(), b"aaa\n");
            cache.clear_all();
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn identical_file_stamps_do_not_authorize_old_bytes() {
        let base = std::env::temp_dir().join(format!("fastsh_same_stamp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let path = canonical_key(&base).join("a");
        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        for watched in [false, true] {
            fs::write(&path, "old").unwrap();
            if watched {
                cache.begin_watched_walk(&base).unwrap();
            }
            let read = || {
                if watched {
                    cache.read_file_for_watched_walk(&path).unwrap()
                } else {
                    cache.read_file_verified(&path).unwrap()
                }
            };
            assert_eq!(&**read(), b"old");
            let time = fs::metadata(&path).unwrap().modified().unwrap();
            for (replace, text) in [(false, "one"), (true, "two")] {
                let tmp = base.join("tmp");
                let dest = if replace { &tmp } else { &path };
                fs::write(dest, text).unwrap();
                fs::File::options()
                    .write(true)
                    .open(dest)
                    .unwrap()
                    .set_modified(time)
                    .unwrap();
                if replace {
                    fs::rename(&tmp, &path).unwrap();
                }
                assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), time);
                assert_eq!(&**read(), text.as_bytes());
            }
            cache.clear_all();
        }
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn overflow_cannot_serve_a_tree_while_the_watcher_is_busy() {
        let base = std::env::temp_dir().join(format!("fastsh_burst_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let root = canonical_key(&base);
        let path = root.join("a");
        fs::write(&path, "old").unwrap();
        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let ticket = cache.begin_watched_walk(&root).unwrap();
        cache.read_file_for_watched_walk(&path).unwrap();
        cache.put_tree(&root, false, false, None, vec![], 0, Some(ticket.clone()));
        assert!(cache.get_tree(&root, false, false, None).is_some());

        // Pin the first invalidation on the file shard, then generate more
        // names than the 64 KiB ReadDirectoryChangesW buffer can hold.
        let guard = cache.content_shard(&lru_key(&path)).lru.write();
        let seq = ticket.0.mutation_seq.load(Ordering::Acquire);
        fs::write(&path, "new").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while ticket.0.mutation_seq.load(Ordering::Acquire) == seq {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
        for i in 0..300 {
            let name = root.join(format!("{i:0128}"));
            fs::write(&name, "").unwrap();
            fs::remove_file(&name).unwrap();
        }
        let hit = cache.get_tree(&root, false, false, None);
        drop(guard);
        assert!(hit.is_none());
        assert_eq!(&**cache.read_file_for_watched_walk(&path).unwrap(), b"new");
        cache.clear_all();
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_stuck_watcher_does_not_hold_up_the_one_who_ends_it() {
        let base = std::env::temp_dir().join(format!("fastsh_stuck_{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let root = canonical_key(&base);
        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let (watcher, _) = cache.begin_watched_walk(&root).unwrap();
        let stuck = thread::spawn(|| thread::sleep(Duration::from_secs(3)));
        let real = watcher.thread_handle.lock().replace(stuck);
        let start = Instant::now();
        cache.clear_all();
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
        real.unwrap().join().unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_busy_watcher_is_passed_by_and_stays() {
        let base = std::env::temp_dir().join(format!("fastsh_busy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let root = canonical_key(&base);
        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let ticket = cache.begin_watched_walk(&root).unwrap();
        cache.put_tree(&root, false, false, None, vec![], 0, Some(ticket.clone()));

        ticket.0.rearming.store(true, Ordering::Release);
        assert!(cache.get_tree(&root, false, false, None).is_none());
        let start = Instant::now();
        let during = cache.begin_watched_walk(&root);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(during.is_none_or(|(watcher, _)| Arc::ptr_eq(&watcher, &ticket.0)));
        ticket.0.rearming.store(false, Ordering::Release);

        let after = cache.begin_watched_walk(&root).unwrap();
        assert!(Arc::ptr_eq(&after.0, &ticket.0));
        assert!(cache.get_tree(&root, false, false, None).is_some());
        cache.clear_all();
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn replacing_watched_root_or_parent_junction_rejects_old_tree_and_walk_ticket() {
        let base = std::env::temp_dir().join(format!("fastsh_root_swap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        for parent in [false, true] {
            let root = base.join("parent").join("d");
            if parent {
                let target = base.join("target");
                fs::create_dir_all(&target).unwrap();
                let junction = std::process::Command::new("cmd")
                    .args(["/d", "/c", "mklink", "/J"])
                    .arg(root.parent().unwrap())
                    .arg(target)
                    .output()
                    .unwrap();
                assert!(junction.status.success());
            }
            fs::create_dir_all(&root).unwrap();
            let file = canonical_key(&root).join("a");
            fs::write(&file, "old").unwrap();
            let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
            let ticket = cache.begin_watched_walk(&root).unwrap();
            cache.read_file_for_watched_walk(&file).unwrap();
            cache.put_tree(&root, false, false, None, vec![], 0, Some(ticket.clone()));
            assert!(cache.get_tree(&root, false, false, None).is_some());
            assert!(cache.probe_raw_watched_bytes(&file).is_some());

            if parent {
                // Windows may deny renaming a parent with an open descendant.
                // Change the parent mapping while the watched target stays live.
                fs::remove_dir(root.parent().unwrap()).unwrap();
            } else {
                fs::rename(&root, base.join("old")).unwrap();
            }
            fs::create_dir_all(&root).unwrap();
            let new_file = root.join("a");
            fs::write(&new_file, "new").unwrap();

            assert!(cache
                .probe_raw_watched_bytes(&canonical_key(&new_file))
                .is_none());
            assert!(cache.get_tree(&root, false, false, None).is_none());
            cache.put_tree(&root, false, false, None, vec![], 0, Some(ticket.clone()));
            assert!(cache.get_tree(&root, false, false, None).is_none());
            assert_ne!(ticket.0.id, cache.begin_watched_walk(&root).unwrap().0.id);
            assert_eq!(
                &**cache.read_file_for_watched_walk(&new_file).unwrap(),
                b"new"
            );
            cache.clear_all();
            fs::remove_dir_all(&base).unwrap();
        }
    }

    #[test]
    fn replacement_watcher_never_revives_previous_watchers_tree() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_watcher_id_{}_{}",
            std::process::id(),
            NEXT_WATCHER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let sub = base.join("sub");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&sub).unwrap();
        let f_a = canonical_key(&base).join("f.txt");
        fs::write(&f_a, "old\n").unwrap();

        let cache = WorkspaceCache::with_capacity(true, MAX_CACHE_CONTENT_BYTES);
        let (dw1, ep1) = cache.begin_watched_walk(&base).unwrap();
        let (pr1, pm1) = dw1.snapshot_epochs();
        let mut scratch = crate::trigram_index::TrigramScratch::new();
        let ext = crate::trigram_index::extract_file_index(b"old\n", 4, 1, 1, 1, &mut scratch);
        let idx = Arc::new(crate::trigram_index::WorkspaceTrigramIndex::build(
            std::slice::from_ref(&f_a),
            vec![ext],
            now_unix_ns(),
        ));
        let entry = CachedFileEntry {
            abs_path: f_a.clone(),
            rel_path: "f.txt".to_string(),
            file_name: "f.txt".to_string(),
            ext_lower: "txt".to_string(),
            is_dir: false,
            is_file: true,
            is_symlink: false,
        };
        assert!(cache.put_tree_with_index(
            &base,
            false,
            false,
            None,
            vec![entry],
            0,
            Some((dw1.clone(), ep1)),
            Some((pr1, pm1)),
            Some(idx),
        ));
        assert!(cache.get_tree(&base, false, false, None).is_some());
        assert_eq!(cache.get_cached_line_count(&f_a), Some((1, 4)));

        // Unwatch `sub` (which also stops ancestor watcher on `base`): MUST evict `base`'s tree too.
        cache.unwatch_root(&sub);
        // Start a brand-new replacement watcher on `base` (also starts at tree_epoch == 1!).
        let (dw2, ep2) = cache.begin_watched_walk(&base).unwrap();
        assert_ne!(dw1.id, dw2.id);
        assert_eq!(ep2, 1);
        assert!(
            cache.get_tree(&base, false, false, None).is_none(),
            "replacement watcher at epoch 1 must NEVER revive previous watcher's tree"
        );
        assert!(cache.get_cached_line_count(&f_a).is_none());

        // Re-populate under dw2, then evict_cached_file must mark live trigram indexes dirty too.
        let (pr2, pm2) = dw2.snapshot_epochs();
        let ext2 = crate::trigram_index::extract_file_index(b"old\n", 4, 1, 1, 1, &mut scratch);
        let idx2 = Arc::new(crate::trigram_index::WorkspaceTrigramIndex::build(
            std::slice::from_ref(&f_a),
            vec![ext2],
            now_unix_ns(),
        ));
        let entry2 = CachedFileEntry {
            abs_path: f_a.clone(),
            rel_path: "f.txt".to_string(),
            file_name: "f.txt".to_string(),
            ext_lower: "txt".to_string(),
            is_dir: false,
            is_file: true,
            is_symlink: false,
        };
        assert!(cache.put_tree_with_index(
            &base,
            false,
            false,
            None,
            vec![entry2],
            0,
            Some((dw2, ep2)),
            Some((pr2, pm2)),
            Some(idx2.clone()),
        ));
        assert_eq!(cache.get_cached_line_count(&f_a), Some((1, 4)));
        cache.evict_cached_file(&f_a);
        assert!(
            cache.get_cached_line_count(&f_a).is_none(),
            "evict_cached_file must mark live trigram indexes dirty so counts are not reused"
        );
        assert!(idx2.has_any_dirty());

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }
}
