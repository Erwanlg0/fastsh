use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::runner_win::OwnedHandle;
use parking_lot::RwLock;
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_IO_PENDING, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_ACTION_MODIFIED, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE,
};

const MAX_CACHE_CONTENT_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_SINGLE_CACHED_FILE_BYTES: usize = 512 * 1024;
const MAX_CACHED_TREE_ENTRIES: usize = 50_000;
const MAX_WATCHED_ROOTS: usize = 8;
const CACHE_SHARD_COUNT: usize = 16;
const MAX_TREES_PER_SHARD: usize = 4;

#[repr(align(64))]
struct TreeShard {
    map: RwLock<HashMap<TreeKey, Arc<TreeRecord>>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

#[repr(align(64))]
struct ContentShard {
    lru: RwLock<ContentLru>,
    hits: AtomicU64,
    misses: AtomicU64,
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
    pub watcher_epoch: u64,
    pub built_at: Instant,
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
    gen_num: u64,
    referenced: AtomicBool,
    bytes: Arc<Vec<u8>>,
}

enum EvictDecision {
    Stale,
    SecondChance,
    Evict,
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

    fn mark_referenced(entry: &FileContentEntry) {
        if !entry.referenced.load(Ordering::Relaxed) {
            entry.referenced.store(true, Ordering::Relaxed);
        }
    }

    fn compact_if_needed(&mut self) {
        if self.order.len() > self.map.len().saturating_mul(2).saturating_add(128) {
            let map = &self.map;
            self.order
                .retain(|(k, g)| map.get(k).is_some_and(|e| e.gen_num == *g));
        }
    }

    fn insert(&mut self, key: String, size: u64, mtime_ns: u128, bytes: Arc<Vec<u8>>) {
        let blen = bytes.len();
        if blen > MAX_SINGLE_CACHED_FILE_BYTES || blen > self.max_bytes {
            self.remove(&key);
            return;
        }
        if let Some(existing) = self.map.get_mut(key.as_str()) {
            let new_total = self
                .total_bytes
                .saturating_sub(existing.bytes.len())
                .saturating_add(blen);
            if new_total <= self.max_bytes {
                existing.size = size;
                existing.mtime_ns = mtime_ns;
                *existing.referenced.get_mut() = true;
                existing.bytes = bytes;
                self.total_bytes = new_total;
                return;
            }
        }
        if let Some(old) = self.map.remove(key.as_str()) {
            self.total_bytes = self.total_bytes.saturating_sub(old.bytes.len());
        }
        while self.total_bytes.saturating_add(blen) > self.max_bytes {
            let Some((evict_key, evict_gen)) = self.order.pop_front() else {
                break;
            };
            let decision = match self.map.get_mut(&evict_key) {
                Some(entry) if entry.gen_num == evict_gen => {
                    if *entry.referenced.get_mut() {
                        *entry.referenced.get_mut() = false;
                        EvictDecision::SecondChance
                    } else {
                        EvictDecision::Evict
                    }
                }
                _ => EvictDecision::Stale,
            };
            match decision {
                EvictDecision::SecondChance => {
                    self.order.push_back((evict_key, evict_gen));
                }
                EvictDecision::Evict => {
                    if let Some(removed) = self.map.remove(&evict_key) {
                        self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
                    }
                }
                EvictDecision::Stale => {}
            }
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
                gen_num,
                referenced: AtomicBool::new(false),
                bytes,
            },
        );
        self.compact_if_needed();
    }

    fn get_if_matching(&self, key: &str, size: u64, mtime_ns: u128) -> Option<Arc<Vec<u8>>> {
        let hit = self.map.get(key)?;
        if hit.size == size && hit.mtime_ns == mtime_ns {
            Self::mark_referenced(hit);
            Some(hit.bytes.clone())
        } else {
            None
        }
    }

    fn get_unchecked(&self, key: &str) -> Option<Arc<Vec<u8>>> {
        let hit = self.map.get(key)?;
        Self::mark_referenced(hit);
        Some(hit.bytes.clone())
    }

    #[cfg(test)]
    fn contains_key(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    fn remove(&mut self, key: &str) {
        if let Some(removed) = self.map.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
            self.compact_if_needed();
        }
    }

    fn remove_under(&mut self, prefix: &str) {
        if self.map.is_empty() {
            return;
        }
        let slash_prefix = format!("{}\\", prefix.trim_end_matches('\\'));
        let mut removed_bytes = 0usize;
        self.map.retain(|k, entry| {
            let matches = k.as_ref() == prefix || k.starts_with(&slash_prefix);
            if matches {
                removed_bytes = removed_bytes.saturating_add(entry.bytes.len());
            }
            !matches
        });
        if removed_bytes > 0 {
            self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
            self.compact_if_needed();
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.total_bytes = 0;
    }
}

pub struct DirWatcher {
    active: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    pub(crate) tree_epoch: Arc<AtomicU64>,
    pub(crate) content_epoch: Arc<AtomicU64>,
    stop_event: Option<Arc<OwnedHandle>>,
}

impl DirWatcher {
    fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(evt) = &self.stop_event {
            if evt.is_valid() {
                unsafe {
                    SetEvent(evt.raw());
                }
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
    trees: [TreeShard; CACHE_SHARD_COUNT],
    watchers: RwLock<VecDeque<(PathBuf, Arc<DirWatcher>)>>,
    contents: [ContentShard; CACHE_SHARD_COUNT],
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

fn tree_shard_index(key: &TreeKey) -> usize {
    let mut h = with_lru_key(&key.root, |k| fnv1a_mixed(k.as_bytes()));
    let flags = u64::from(key.hidden)
        | (u64::from(key.no_ignore) << 1)
        | key
            .max_depth
            .map_or(u64::MAX, |d| d as u64)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^= flags;
    h ^= h >> 33;
    (h as usize) & (CACHE_SHARD_COUNT - 1)
}

thread_local! { static LRU_KEY_SCRATCH: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) }; }
fn lru_key_into(p: &Path, buf: &mut String) {
    buf.clear();
    let s = p.to_string_lossy();
    let (prefix, raw) = if let Some(unc) = s.strip_prefix(r"\\?\UNC\") { ("\\\\", unc) } else { ("", s.strip_prefix(r"\\?\").unwrap_or(&s)) };
    buf.push_str(prefix);
    buf.extend(raw.chars().map(|c| if c == '/' { '\\' } else { c.to_ascii_lowercase() }));
}
fn lru_key(p: &Path) -> String { let mut buf = String::new(); lru_key_into(p, &mut buf); buf }
fn with_lru_key<T>(p: &Path, f: impl FnOnce(&str) -> T) -> T {
    LRU_KEY_SCRATCH.with(|c| { let mut b = c.borrow_mut(); lru_key_into(p, &mut b); f(&b) })
}

fn canonical_key(p: &Path) -> PathBuf {
    let clean = crate::shell::canonicalize_clean(p).unwrap_or_else(|_| p.to_path_buf());
    PathBuf::from(clean.to_string_lossy().replace('/', "\\"))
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

impl WorkspaceCache {
    fn with_capacity(enabled: bool, max_content_bytes: usize) -> Self {
        let per_shard_bytes = if max_content_bytes == 0 {
            0
        } else {
            (max_content_bytes / CACHE_SHARD_COUNT).max(1)
        };
        Self {
            enabled: AtomicBool::new(enabled),
            trees: std::array::from_fn(|_| TreeShard {
                map: RwLock::new(HashMap::new()),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
            }),
            watchers: RwLock::new(VecDeque::new()),
            contents: std::array::from_fn(|_| ContentShard {
                lru: RwLock::new(ContentLru::new(per_shard_bytes)),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
            }),
        }
    }

    fn content_shard(&self, key: &str) -> &ContentShard {
        &self.contents[content_shard_index(key)]
    }

    fn tree_shard(&self, key: &TreeKey) -> &TreeShard {
        &self.trees[tree_shard_index(key)]
    }

    fn remove_content_key(&self, key: &str) {
        self.content_shard(key).lru.write().remove(key);
    }

    fn remove_content_under(&self, prefix: &str) {
        for shard in &self.contents {
            shard.lru.write().remove_under(prefix);
        }
    }

    fn remove_trees_for_root(&self, root: &Path) {
        for shard in &self.trees {
            shard.map.write().retain(|k, _| k.root != root);
        }
    }

    fn remove_trees_under(&self, root: &Path) {
        for shard in &self.trees {
            shard.map.write().retain(|k, _| !paths_ci_prefix(&k.root, root));
        }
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
        for shard in &self.trees {
            shard.map.write().clear();
        }
        let mut w = self.watchers.write();
        while let Some((_, dw)) = w.pop_front() {
            dw.stop();
        }
        drop(w);
        for shard in &self.contents {
            shard.lru.write().clear();
        }
    }

    #[allow(dead_code)]
    pub fn unwatch_root(&self, root: &Path) {
        let key_root = canonical_key(root);
        self.remove_trees_under(&key_root);
        let mut w = self.watchers.write();
        let mut kept = VecDeque::new();
        while let Some((p, dw)) = w.pop_front() {
            if paths_ci_prefix(&p, &key_root) || paths_ci_prefix(&key_root, &p) {
                dw.stop();
            } else {
                kept.push_back((p, dw));
            }
        }
        *w = kept;
        drop(w);
        self.remove_content_under(&lru_key(&key_root));
    }

    pub fn invalidate_file_mutation(&self, path: &Path, created_or_deleted: bool) {
        if !self.is_enabled() {
            return;
        }
        let canon = canonical_key(path);
        let raw_key = lru_key(path);
        let canon_key = lru_key(&canon);
        self.remove_content_key(&raw_key);
        if canon_key != raw_key {
            self.remove_content_key(&canon_key);
        }
        let name = canon
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if created_or_deleted || name == ".gitignore" || name == ".ignore" || canon.is_dir() {
            self.invalidate_tree(&canon);
        } else {
            let watchers = self.watchers.read();
            for (p, dw) in watchers.iter() {
                if paths_ci_prefix(&canon, p) {
                    dw.content_epoch.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
    }

    pub fn invalidate_tree(&self, path: &Path) {
        if !self.is_enabled() {
            return;
        }
        let canon = canonical_key(path);
        {
            let watchers = self.watchers.read();
            for (p, dw) in watchers.iter() {
                if paths_ci_prefix(&canon, p) || paths_ci_prefix(p, &canon) {
                    dw.tree_epoch.fetch_add(1, Ordering::AcqRel);
                    dw.content_epoch.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
        for shard in &self.trees {
            let trees = shard.map.read();
            for (k, rec) in trees.iter() {
                if paths_ci_prefix(&canon, &k.root) || paths_ci_prefix(&k.root, &canon) {
                    rec.dirty.store(true, Ordering::Release);
                }
            }
        }
        let raw_key = lru_key(path);
        let canon_key = lru_key(&canon);
        self.remove_content_under(&raw_key);
        if canon_key != raw_key {
            self.remove_content_under(&canon_key);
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
        let dw = self.ensure_watcher(&canon_root);
        if !dw.active.load(Ordering::Acquire) {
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
        let key = TreeKey {
            root: canonical_key(root),
            hidden,
            no_ignore,
            max_depth,
        };
        let current_epoch = {
            let watchers = self.watchers.read();
            watchers
                .iter()
                .find(|(p, _)| *p == key.root)
                .and_then(|(_, w)| {
                    if w.active.load(Ordering::Acquire) {
                        Some(w.tree_epoch.load(Ordering::Acquire))
                    } else {
                        None
                    }
                })
        };

        let shard = self.tree_shard(&key);
        let Some(watcher_epoch) = current_epoch else {
            shard.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };

        let guard = shard.map.read();
        if let Some(rec) = guard.get(&key) {
            if !rec.dirty.load(Ordering::Acquire) && rec.watcher_epoch == watcher_epoch {
                shard.hits.fetch_add(1, Ordering::Relaxed);
                return Some(rec.clone());
            }
        }
        shard.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_tree(
        &self,
        root: &Path,
        hidden: bool,
        no_ignore: bool,
        max_depth: Option<usize>,
        mut entries: Vec<CachedFileEntry>,
        skipped_ignored: usize,
        walk_ticket: Option<(Arc<DirWatcher>, u64)>,
    ) {
        if !self.is_enabled() || entries.len() > MAX_CACHED_TREE_ENTRIES {
            return;
        }
        let canon_root = canonical_key(root);
        if !canon_root.is_dir() {
            return;
        }
        let (dw, walk_epoch) = match walk_ticket {
            Some((dw, epoch)) => {
                if !dw.active.load(Ordering::Acquire)
                    || dw.tree_epoch.load(Ordering::Acquire) != epoch
                {
                    return;
                }
                (dw, epoch)
            }
            None => {
                let dw = self.ensure_watcher(&canon_root);
                if !dw.active.load(Ordering::Acquire) {
                    return;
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

        if dw.tree_epoch.load(Ordering::Acquire) != walk_epoch {
            return;
        }

        let key = TreeKey {
            root: canon_root.clone(),
            hidden,
            no_ignore,
            max_depth,
        };
        let rec = Arc::new(TreeRecord {
            root: canon_root,
            hidden,
            no_ignore,
            max_depth,
            entries: Arc::new(entries),
            skipped_ignored,
            dirty: Arc::new(AtomicBool::new(false)),
            watcher_epoch: walk_epoch,
            built_at: Instant::now(),
        });
        let mut trees = self.tree_shard(&key).map.write();
        if trees.len() >= MAX_TREES_PER_SHARD && !trees.contains_key(&key) {
            trees.clear();
        }
        trees.insert(key, rec);
    }

    fn ensure_watcher(&self, canon_root: &Path) -> Arc<DirWatcher> {
        let mut evicted_roots = Vec::new();
        {
            let mut watchers = self.watchers.write();
            let mut i = 0;
            while i < watchers.len() {
                if !watchers[i].1.active.load(Ordering::Acquire)
                    || watchers[i].1.stop.load(Ordering::Acquire)
                {
                    if let Some((dead_root, dead_w)) = watchers.remove(i) {
                        dead_w.stop();
                        evicted_roots.push(dead_root);
                    }
                } else {
                    i += 1;
                }
            }
            if let Some((_, existing)) = watchers.iter().find(|(p, _)| p == canon_root) {
                let ret = existing.clone();
                drop(watchers);
                for old_root in evicted_roots {
                    self.remove_trees_for_root(&old_root);
                    self.remove_content_under(&lru_key(&old_root));
                }
                return ret;
            }

            while watchers.len() >= MAX_WATCHED_ROOTS {
                if let Some((old_root, old_w)) = watchers.pop_front() {
                    old_w.stop();
                    evicted_roots.push(old_root);
                }
            }

            let watcher = spawn_dir_watcher(canon_root.to_path_buf());
            if watcher.active.load(Ordering::Acquire) {
                watchers.push_back((canon_root.to_path_buf(), watcher.clone()));
            }
            drop(watchers);
            for old_root in evicted_roots {
                self.remove_trees_for_root(&old_root);
                self.remove_content_under(&lru_key(&old_root));
            }
            watcher
        }
    }

    /// Fast O(1) read-lock cache lookup returning `None` on miss (used for cache-only fast path).
    pub fn get_cached_bytes(&self, path: &Path) -> Option<Arc<Vec<u8>>> {
        if !self.is_enabled() {
            return None;
        }
        with_lru_key(path, |k| {
            let shard = self.content_shard(k);
            let hit = shard.lru.read().get_unchecked(k)?;
            shard.hits.fetch_add(1, Ordering::Relaxed);
            Some(hit)
        })
    }

    /// Reads file bytes with metadata validation against the hot CLOCK cache.
    pub fn read_file_verified(&self, path: &Path) -> std::io::Result<Arc<Vec<u8>>> {
        if !self.is_enabled() {
            return fs::read(path).map(Arc::new);
        }
        let canon = canonical_key(path);
        let meta = fs::metadata(&canon)?;
        let (size, mtime_ns) = metadata_sig(&meta);
        if size as usize <= MAX_SINGLE_CACHED_FILE_BYTES {
            if let Some(hit) = with_lru_key(&canon, |k| {
                let shard = self.content_shard(k);
                let hit = shard.lru.read().get_if_matching(k, size, mtime_ns)?;
                shard.hits.fetch_add(1, Ordering::Relaxed);
                Some(hit)
            }) {
                return Ok(hit);
            }
        }
        let key = lru_key(&canon);
        let shard = self.content_shard(&key);
        shard.misses.fetch_add(1, Ordering::Relaxed);
        let bytes = Arc::new(fs::read(&canon)?);
        if bytes.len() <= MAX_SINGLE_CACHED_FILE_BYTES
            && memchr::memchr(0, &bytes[..bytes.len().min(8192)]).is_none()
        {
            shard.lru.write().insert(key, size, mtime_ns, bytes.clone());
        }
        Ok(bytes)
    }

    /// Fast hot-walk file read when `ReadDirectoryChangesW` guarantees eviction on writes.
    pub fn read_file_for_watched_walk(&self, path: &Path) -> std::io::Result<Arc<Vec<u8>>> {
        if !self.is_enabled() {
            return fs::read(path).map(Arc::new);
        }
        if let Some(hit) = with_lru_key(path, |k| {
            let shard = self.content_shard(k);
            let hit = shard.lru.read().get_unchecked(k)?;
            shard.hits.fetch_add(1, Ordering::Relaxed);
            Some(hit)
        }) {
            return Ok(hit);
        }
        let key = lru_key(path);
        let shard = self.content_shard(&key);
        shard.misses.fetch_add(1, Ordering::Relaxed);
        let file = fs::File::open(path)?;
        let meta = file.metadata()?;
        let (size, mtime_ns) = metadata_sig(&meta);
        let mut raw = Vec::with_capacity(size.min(MAX_SINGLE_CACHED_FILE_BYTES as u64) as usize);
        std::io::Read::read_to_end(&mut std::io::BufReader::new(file), &mut raw)?;
        let bytes = Arc::new(raw);
        if bytes.len() <= MAX_SINGLE_CACHED_FILE_BYTES
            && memchr::memchr(0, &bytes[..bytes.len().min(8192)]).is_none()
        {
            shard.lru.write().insert(key, size, mtime_ns, bytes.clone());
        }
        Ok(bytes)
    }

    pub fn put_file_bytes_batch(&self, items: Vec<(PathBuf, u64, u128, Arc<Vec<u8>>)>) {
        if !self.is_enabled() || items.is_empty() {
            return;
        }
        if items.len() == 1 {
            if let Some((p, size, mtime_ns, bytes)) = items.into_iter().next() {
                if bytes.len() <= MAX_SINGLE_CACHED_FILE_BYTES {
                    let key = lru_key(&p);
                    self.content_shard(&key)
                        .lru
                        .write()
                        .insert(key, size, mtime_ns, bytes);
                }
            }
            return;
        }
        struct ShardInsertItem {
            key: String,
            size: u64,
            mtime_ns: u128,
            bytes: Arc<Vec<u8>>,
        }
        let mut per_shard: [Vec<ShardInsertItem>; CACHE_SHARD_COUNT] =
            std::array::from_fn(|_| Vec::new());
        for (p, size, mtime_ns, bytes) in items {
            if bytes.len() <= MAX_SINGLE_CACHED_FILE_BYTES {
                let key = lru_key(&p);
                let idx = content_shard_index(&key);
                per_shard[idx].push(ShardInsertItem {
                    key,
                    size,
                    mtime_ns,
                    bytes,
                });
            }
        }
        for (shard, batch) in self.contents.iter().zip(per_shard) {
            if batch.is_empty() {
                continue;
            }
            let mut lru = shard.lru.write();
            for item in batch {
                lru.insert(item.key, item.size, item.mtime_ns, item.bytes);
            }
        }
    }

    pub fn stats_summary(&self) -> (usize, usize, usize, u64, u64) {
        let mut tree_count = 0usize;
        let mut entry_count = 0usize;
        let mut hits = 0u64;
        let mut misses = 0u64;
        for shard in &self.trees {
            let guard = shard.map.read();
            tree_count += guard.len();
            entry_count += guard.values().map(|r| r.entries.len()).sum::<usize>();
            hits += shard.hits.load(Ordering::Relaxed);
            misses += shard.misses.load(Ordering::Relaxed);
        }
        let mut lru_bytes = 0usize;
        for shard in &self.contents {
            lru_bytes += shard.lru.read().total_bytes;
            hits += shard.hits.load(Ordering::Relaxed);
            misses += shard.misses.load(Ordering::Relaxed);
        }
        (tree_count, entry_count, lru_bytes, hits, misses)
    }
}

fn spawn_dir_watcher(root: PathBuf) -> Arc<DirWatcher> {
    let active = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let tree_epoch = Arc::new(AtomicU64::new(1));
    let content_epoch = Arc::new(AtomicU64::new(1));

    let wide: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dir_raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    if dir_raw == INVALID_HANDLE_VALUE || dir_raw.is_null() {
        return Arc::new(DirWatcher {
            active,
            stop,
            tree_epoch,
            content_epoch,
            stop_event: None,
        });
    }
    let dir_handle = Arc::new(OwnedHandle(dir_raw));

    let io_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    let stop_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    if io_raw.is_null() || stop_raw.is_null() {
        if !io_raw.is_null() {
            drop(OwnedHandle(io_raw));
        }
        if !stop_raw.is_null() {
            drop(OwnedHandle(stop_raw));
        }
        return Arc::new(DirWatcher {
            active,
            stop,
            tree_epoch,
            content_epoch,
            stop_event: None,
        });
    }
    let io_event = Arc::new(OwnedHandle(io_raw));
    let stop_event = Arc::new(OwnedHandle(stop_raw));

    let (ready_tx, ready_rx) = mpsc::sync_channel::<bool>(1);

    let active_t = active.clone();
    let stop_t = stop.clone();
    let tree_ep_t = tree_epoch.clone();
    let content_ep_t = content_epoch.clone();
    let dir_t = dir_handle.clone();
    let io_t = io_event.clone();
    let stop_ev_t = stop_event.clone();
    let root_t = root.clone();

    thread::spawn(move || {
        let mut buf = vec![0u32; 16 * 1024]; // 64 KB, 4-byte aligned
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME
            | FILE_NOTIFY_CHANGE_LAST_WRITE
            | FILE_NOTIFY_CHANGE_SIZE;
        let mut armed_sent = false;

        while !stop_t.load(Ordering::Acquire) {
            unsafe {
                ResetEvent(io_t.raw());
            }
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = io_t.raw();

            let ok = unsafe {
                ReadDirectoryChangesW(
                    dir_t.raw(),
                    buf.as_mut_ptr() as *mut core::ffi::c_void,
                    (buf.len() * std::mem::size_of::<u32>()) as u32,
                    1,
                    filter,
                    null_mut(),
                    &mut ov,
                    None,
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    if !armed_sent {
                        let _ = ready_tx.send(false);
                    }
                    break;
                }
            }
            if !armed_sent {
                armed_sent = true;
                active_t.store(true, Ordering::Release);
                let _ = ready_tx.send(true);
            }

            let handles = [io_t.raw(), stop_ev_t.raw()];
            let wait_res = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if wait_res != WAIT_OBJECT_0 || stop_t.load(Ordering::Acquire) {
                unsafe {
                    CancelIoEx(dir_t.raw(), &ov);
                    let mut dummy: u32 = 0;
                    GetOverlappedResult(dir_t.raw(), &ov, &mut dummy, 1);
                }
                break;
            }

            let mut returned: u32 = 0;
            let got = unsafe { GetOverlappedResult(dir_t.raw(), &ov, &mut returned, 1) };
            if got == 0 || stop_t.load(Ordering::Acquire) {
                break;
            }
            if returned == 0 {
                tree_ep_t.fetch_add(1, Ordering::AcqRel);
                content_ep_t.fetch_add(1, Ordering::AcqRel);
                global().remove_content_under(&lru_key(&root_t));
                continue;
            }

            let ret_len = (returned as usize).min(buf.len() * std::mem::size_of::<u32>());
            let buf_bytes =
                unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, ret_len) };

            let mut offset = 0usize;
            let mut structural_change = false;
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
                let mut wide_name = Vec::with_capacity(name_len / 2);
                for chunk in buf_bytes[name_start..name_end].as_chunks::<2>().0 {
                    wide_name.push(u16::from_le_bytes([chunk[0], chunk[1]]));
                }
                let rel = OsString::from_wide(&wide_name);
                let full_changed = root_t.join(&rel);
                let changed_key = lru_key(&full_changed);
                if action == FILE_ACTION_MODIFIED {
                    global().remove_content_key(&changed_key);
                } else {
                    global().remove_content_under(&changed_key);
                }
                content_ep_t.fetch_add(1, Ordering::AcqRel);

                let rel_lower = rel.to_string_lossy().to_ascii_lowercase();
                if action != FILE_ACTION_MODIFIED
                    || rel_lower.ends_with(".gitignore")
                    || rel_lower.ends_with(".ignore")
                {
                    structural_change = true;
                }

                if next_entry == 0 {
                    break;
                }
                if next_entry < 12 || offset.saturating_add(next_entry) > ret_len {
                    break;
                }
                offset += next_entry;
            }

            if structural_change {
                tree_ep_t.fetch_add(1, Ordering::AcqRel);
            }
        }

        global().remove_content_under(&lru_key(&root_t));
        content_ep_t.fetch_add(1, Ordering::AcqRel);
        tree_ep_t.fetch_add(1, Ordering::AcqRel);
        active_t.store(false, Ordering::Release);
    });

    let _ = ready_rx.recv_timeout(Duration::from_millis(500));

    Arc::new(DirWatcher {
        active,
        stop,
        tree_epoch,
        content_epoch,
        stop_event: Some(stop_event),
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

        let mut lru = ContentLru::new(10);
        lru.insert("a".into(), 1, 0, Arc::new(vec![1; 6]));
        lru.insert("b".into(), 1, 0, Arc::new(vec![2; 6]));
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
        let d1 = cache.read_file_verified(&child).unwrap();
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
    fn clock_retains_hot_entries_under_cold_scan_pressure() {
        let mut lru = ContentLru::new(16 * 1024);
        let payload = Arc::new(vec![b'x'; 1024]);
        for h in 0..4usize {
            lru.insert(format!("hot_{h}"), 1024, 1, payload.clone());
        }

        let mut hot_hits = 0usize;
        let mut hot_lookups = 0usize;
        for round in 0..20usize {
            for c in 0..12usize {
                lru.insert(format!("cold_{round}_{c}"), 1024, 1, payload.clone());
                if c % 3 == 2 {
                    for h in 0..4usize {
                        hot_lookups += 1;
                        let hit = if h % 2 == 0 {
                            lru.get_if_matching(&format!("hot_{h}"), 1024, 1)
                        } else {
                            lru.get_unchecked(&format!("hot_{h}"))
                        };
                        if hit.is_some() {
                            hot_hits += 1;
                        }
                    }
                }
            }
        }

        assert_eq!(hot_hits, hot_lookups);
        assert!(lru.total_bytes <= 16 * 1024);
    }

    #[test]
    fn clock_evicts_formerly_hot_entry_once_it_goes_cold() {
        let mut lru = ContentLru::new(12);
        lru.insert("hot".into(), 6, 1, Arc::new(vec![1; 6]));
        lru.insert("cold1".into(), 6, 1, Arc::new(vec![2; 6]));

        assert!(lru.get_if_matching("hot", 6, 1).is_some());

        lru.insert("cold2".into(), 6, 1, Arc::new(vec![3; 6]));
        assert!(lru.contains_key("hot"));
        assert!(!lru.contains_key("cold1"));
        assert!(lru.contains_key("cold2"));

        lru.insert("cold3".into(), 6, 1, Arc::new(vec![4; 6]));
        assert!(!lru.contains_key("hot"));
        assert!(lru.contains_key("cold2"));
        assert!(lru.contains_key("cold3"));
        assert_eq!(lru.total_bytes, 12);
    }

    #[test]
    fn insert_oversized_file_removes_stale_cached_entry() {
        let mut lru = ContentLru::new(16);
        lru.insert("growing".into(), 8, 1, Arc::new(vec![1; 8]));
        assert!(lru.contains_key("growing"));
        assert_eq!(lru.total_bytes, 8);

        lru.insert("growing".into(), 32, 2, Arc::new(vec![2; 32]));
        assert!(!lru.contains_key("growing"));
        assert_eq!(lru.total_bytes, 0);
    }

    #[test]
    fn shard_hashing_distributes_paths_and_trees_across_shards() {
        use std::collections::HashSet;

        let content_shards: HashSet<usize> = (0..64usize)
            .map(|i| content_shard_index(&lru_key(Path::new(&format!(r"C:\repo\src\mod_{i}.rs")))))
            .collect();
        assert!(
            content_shards.len() >= 8,
            "expected paths to spread across shards, got {}",
            content_shards.len()
        );

        let k1 = lru_key(Path::new("C:/Repo/SRC/Main.RS"));
        let k2 = lru_key(Path::new(r"\\?\c:\repo\src\main.rs"));
        assert_eq!(content_shard_index(&k1), content_shard_index(&k2));

        let tree_shards: HashSet<usize> = (0..32usize)
            .map(|i| {
                tree_shard_index(&TreeKey {
                    root: PathBuf::from(format!(r"C:\repo\pkg_{i}")),
                    hidden: i % 2 == 0,
                    no_ignore: i % 3 == 0,
                    max_depth: (i % 4 == 0).then_some(i),
                })
            })
            .collect();
        assert!(
            tree_shards.len() >= 8,
            "expected trees to spread across shards, got {}",
            tree_shards.len()
        );
    }

    #[test]
    fn sharded_cache_handles_concurrent_content_and_tree_access() {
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
        let ticket = cache.begin_watched_walk(&base);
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
            ticket,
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
                            let tree = c.get_tree(&root, false, false, None);
                            assert!(tree.is_some());
                        }
                        3 => {
                            let payload = Arc::new(format!("pub const V_{idx}: usize = {idx};\n").into_bytes());
                            c.put_file_bytes_batch(vec![(
                                path.clone(),
                                payload.len() as u64,
                                1,
                                payload,
                            )]);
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
        let (tree_count, entry_count, _, hits, _) = cache.stats_summary();
        assert_eq!(tree_count, 1);
        assert_eq!(entry_count, 32);
        assert!(hits > 0);

        cache.unwatch_root(&base);
        cache.clear_all();
        let _ = fs::remove_dir_all(&base);
    }
}
