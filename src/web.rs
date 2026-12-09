use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::future::join_all;
use htmd::element_handler::{ElementHandler, HandlerResult, Handlers};
use htmd::node::{Node, NodeType};
use htmd::{Element, HtmlToMarkdown};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, ETAG, IF_NONE_MATCH, LOCATION};
use reqwest::{Client, Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::atomic_fs::{self, SafeAtomicFile};
use crate::digest::{self, DocKind, JumpHint};
use crate::output;
use crate::shell::SourceRef;

#[allow(dead_code)]
pub const DEFAULT_FETCH_MAX_CHARS: usize = 24_000;
const MAX_TEXT_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_BINARY_SAVE_BYTES: usize = 50 * 1024 * 1024;
const CACHE_TTL_SECS: u64 = 3600;
const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 3_000;
const DEFAULT_TOTAL_TIMEOUT_MS: u64 = 8_000;
const MAX_MEM_CACHE_ENTRIES: usize = 64;
const MAX_DOM_DEPTH: usize = 64;
const MAX_BOUNDED_HTML_BYTES: usize = 4 * 1024 * 1024;
const WEB_CACHE_GC_TTL_SECS: u64 = 24 * 3600;
const WEB_CACHE_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const WEB_CACHE_GC_SCAN_CAP: usize = 4096;

static WEB_CACHE_GC_SEQ: AtomicU64 = AtomicU64::new(0);
static WEB_CACHE_LAST_GC_SECS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct MemCacheEntry {
    ts: u64,
    original_bytes: usize,
    kind: String,
    final_url: String,
    x_markdown_tokens: Option<String>,
    is_link_hub: bool,
    cache_path: PathBuf,
    body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SsrfPolicy {
    Strict,
    LoopbackOnly,
}

struct SsrfSafeResolver {
    policy: SsrfPolicy,
}

impl reqwest::dns::Resolve for SsrfSafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let policy = self.policy;
        let host = name.as_str().to_string();
        Box::pin(async move {
            if is_disallowed_hostname(&host, policy) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("[blocked by SSRF guard: host '{host}' is not allowed]"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| {
                    Box::new(std::io::Error::new(
                        e.kind(),
                        format!("[blocked by SSRF guard: DNS lookup failed for '{host}': {e}]"),
                    )) as Box<dyn std::error::Error + Send + Sync>
                })?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("[blocked by SSRF guard: DNS returned no addresses for '{host}']"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                if !is_ip_allowed(addr.ip(), policy) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "[blocked by SSRF guard: host '{host}' resolves to disallowed IP '{}']",
                            addr.ip()
                        ),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

struct WebRuntime {
    strict_client: Client,
    loopback_client: Client,
    provider_client: Client,
    cache_dir: PathBuf,
    mem_cache: Mutex<HashMap<String, MemCacheEntry>>,
}

static WEB_RUNTIME: OnceLock<Result<WebRuntime, String>> = OnceLock::new();

fn build_http_client(resolver: Option<SsrfSafeResolver>) -> Result<Client, String> {
    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_static(
            "text/markdown, text/plain;q=0.9, text/html;q=0.8, application/json;q=0.7, */*;q=0.5",
        ),
    );
    let mut builder = Client::builder()
        .connect_timeout(Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS))
        .timeout(Duration::from_millis(DEFAULT_TOTAL_TIMEOUT_MS))
        .http2_adaptive_window(true)
        .pool_max_idle_per_host(16)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!(
            "fastsh/",
            env!("CARGO_PKG_VERSION"),
            " (Windows NT 10.0; Win64; x64)"
        ))
        .default_headers(headers);
    if let Some(res) = resolver {
        builder = builder.dns_resolver(res);
    }
    builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

fn web_runtime() -> Result<&'static WebRuntime, String> {
    WEB_RUNTIME
        .get_or_init(|| {
            let strict_client = build_http_client(Some(SsrfSafeResolver {
                policy: SsrfPolicy::Strict,
            }))?;
            let loopback_client = build_http_client(Some(SsrfSafeResolver {
                policy: SsrfPolicy::LoopbackOnly,
            }))?;
            let provider_client = build_http_client(None)?;

            let cache_dir = default_cache_dir();
            Ok(WebRuntime {
                strict_client,
                loopback_client,
                provider_client,
                cache_dir,
                mem_cache: Mutex::new(HashMap::new()),
            })
        })
        .as_ref()
        .map_err(|e| e.clone())
}

fn default_cache_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local).join("fastsh").join("cache").join("web");
        }
    }
    std::env::temp_dir().join("fastsh-web-cache")
}

/// Pure-Rust 128-bit FNV-1a hex digest for compact cache keys without extra crates.
fn cache_key(url: &str, raw: bool) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0xaf63_bd4c_8601_b7df;
    let mode_byte = if raw { 1u8 } else { 0u8 };
    for &b in std::iter::once(&mode_byte).chain(url.as_bytes()) {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 = h2.wrapping_mul(0x0000_0100_0000_01b3);
        h2 ^= b as u64;
    }
    format!("{h1:016x}{h2:016x}")
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Serialize, Deserialize)]
struct CacheMeta {
    url: String,
    #[serde(default)]
    final_url: String,
    status: u16,
    original_bytes: usize,
    cleaned_bytes: usize,
    kind: String,
    cached_at_secs: u64,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    x_markdown_tokens: Option<String>,
    #[serde(default)]
    is_link_hub: bool,
}

#[derive(Clone)]
struct CachedRecord {
    body: String,
    original_bytes: usize,
    kind: String,
    final_url: String,
    etag: Option<String>,
    x_markdown_tokens: Option<String>,
    is_link_hub: bool,
    cache_path: PathBuf,
}

enum CacheLookup {
    Fresh(CachedRecord),
    Expired(CachedRecord),
    Miss,
}

fn insert_mem_cache(rt: &WebRuntime, key: String, entry: MemCacheEntry) {
    if let Ok(mut mem) = rt.mem_cache.lock() {
        if mem.len() >= MAX_MEM_CACHE_ENTRIES && !mem.contains_key(&key) {
            mem.clear();
        }
        mem.insert(key, entry);
    }
}

fn read_cache_status(rt: &WebRuntime, url: &str, raw: bool) -> CacheLookup {
    let key = cache_key(url, raw);
    let now = now_unix_secs();
    if let Ok(mem) = rt.mem_cache.lock() {
        if let Some(hit) = mem.get(&key) {
            if now.saturating_sub(hit.ts) < CACHE_TTL_SECS {
                return CacheLookup::Fresh(CachedRecord {
                    body: hit.body.clone(),
                    original_bytes: hit.original_bytes,
                    kind: hit.kind.clone(),
                    final_url: hit.final_url.clone(),
                    etag: None,
                    x_markdown_tokens: hit.x_markdown_tokens.clone(),
                    is_link_hub: hit.is_link_hub,
                    cache_path: hit.cache_path.clone(),
                });
            }
        }
    }

    // Best-effort cleanup of legacy `.cache` files
    let legacy_path = rt.cache_dir.join(format!("{key}.cache"));
    if legacy_path.exists() {
        let _ = fs::remove_file(&legacy_path);
    }

    let meta_path = rt.cache_dir.join(format!("{key}.meta.json"));
    let body_path = rt.cache_dir.join(format!("{key}.txt"));
    let Ok(meta_str) = fs::read_to_string(&meta_path) else {
        return CacheLookup::Miss;
    };
    let Ok(meta) = serde_json::from_str::<CacheMeta>(&meta_str) else {
        return CacheLookup::Miss;
    };
    let Ok(body) = fs::read_to_string(&body_path) else {
        return CacheLookup::Miss;
    };
    if meta.url != url || meta.cleaned_bytes != body.len() {
        return CacheLookup::Miss;
    }

    let final_url = if meta.final_url.is_empty() {
        meta.url.clone()
    } else {
        meta.final_url
    };
    let orig_b = meta.original_bytes.max(body.len());
    let rec = CachedRecord {
        body: body.clone(),
        original_bytes: orig_b,
        kind: meta.kind.clone(),
        final_url: final_url.clone(),
        etag: meta.etag,
        x_markdown_tokens: meta.x_markdown_tokens.clone(),
        is_link_hub: meta.is_link_hub,
        cache_path: body_path.clone(),
    };
    if now.saturating_sub(meta.cached_at_secs) < CACHE_TTL_SECS {
        insert_mem_cache(
            rt,
            key,
            MemCacheEntry {
                ts: meta.cached_at_secs,
                original_bytes: orig_b,
                kind: meta.kind,
                final_url,
                x_markdown_tokens: meta.x_markdown_tokens,
                is_link_hub: meta.is_link_hub,
                cache_path: body_path,
                body,
            },
        );
        CacheLookup::Fresh(rec)
    } else {
        CacheLookup::Expired(rec)
    }
}

fn read_cached_body_by_path(url: &str, raw: bool, cache_path: Option<&Path>) -> Option<String> {
    if let Ok(rt) = web_runtime() {
        let key = cache_key(url, raw);
        if let Ok(mem) = rt.mem_cache.lock() {
            if let Some(hit) = mem.get(&key) {
                return Some(hit.body.clone());
            }
        }
    }
    cache_path.and_then(|p| fs::read_to_string(p).ok())
}

pub(crate) fn read_cached_display_body(
    url: &str,
    raw: bool,
    keep_links: bool,
    cache_path: Option<&Path>,
) -> Option<String> {
    let body = read_cached_body_by_path(url, raw, cache_path)?;
    if raw || keep_links {
        return Some(body);
    }
    let base = Url::parse(url).ok();
    let hub = is_link_hub(url, &body);
    Some(strip_doc_links_for_display(&body, base.as_ref(), hub, keep_links))
}

#[allow(clippy::too_many_arguments)]
fn write_cache(
    rt: &WebRuntime,
    url: &str,
    final_url: &str,
    raw: bool,
    status: u16,
    original_bytes: usize,
    kind: &str,
    etag: Option<String>,
    x_markdown_tokens: Option<String>,
    is_link_hub: bool,
    body: &str,
) -> PathBuf {
    let key = cache_key(url, raw);
    let now = now_unix_secs();
    let body_path = rt.cache_dir.join(format!("{key}.txt"));
    let meta_path = rt.cache_dir.join(format!("{key}.meta.json"));
    let legacy_path = rt.cache_dir.join(format!("{key}.cache"));

    insert_mem_cache(
        rt,
        key.clone(),
        MemCacheEntry {
            ts: now,
            original_bytes,
            kind: kind.to_string(),
            final_url: final_url.to_string(),
            x_markdown_tokens: x_markdown_tokens.clone(),
            is_link_hub,
            cache_path: body_path.clone(),
            body: body.to_string(),
        },
    );

    if fs::create_dir_all(&rt.cache_dir).is_err() {
        return body_path;
    }
    let meta = CacheMeta {
        url: url.to_string(),
        final_url: final_url.to_string(),
        status,
        original_bytes,
        cleaned_bytes: body.len(),
        kind: kind.to_string(),
        cached_at_secs: now,
        etag,
        x_markdown_tokens,
        is_link_hub,
    };
    if let Ok(meta_json) = serde_json::to_string(&meta) {
        if atomic_fs::write_atomic_safe(&body_path, body.as_bytes(), None, false).is_ok() {
            let _ = atomic_fs::write_atomic_safe(&meta_path, meta_json.as_bytes(), None, false);
        }
    }
    if legacy_path.exists() {
        let _ = fs::remove_file(&legacy_path);
    }
    maybe_gc_web_cache(&rt.cache_dir, now, Some(&key));
    body_path
}

fn maybe_gc_web_cache(cache_dir: &Path, now_secs: u64, skip_key: Option<&str>) {
    let seq = WEB_CACHE_GC_SEQ.fetch_add(1, Ordering::Relaxed);
    let last = WEB_CACHE_LAST_GC_SECS.load(Ordering::Relaxed);
    if seq == 0 || seq.is_multiple_of(32) || now_secs.saturating_sub(last) >= 300 {
        WEB_CACHE_LAST_GC_SECS.store(now_secs, Ordering::Relaxed);
        gc_web_cache_with_limits(
            cache_dir,
            now_secs,
            WEB_CACHE_GC_TTL_SECS,
            WEB_CACHE_MAX_TOTAL_BYTES,
            skip_key,
        );
    }
}

fn is_cache_key_stem(stem: &str) -> bool {
    stem.len() == 32 && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn gc_web_cache_with_limits(
    cache_dir: &Path,
    now_secs: u64,
    ttl_secs: u64,
    max_total_bytes: u64,
    skip_key: Option<&str>,
) {
    struct KeyEntry {
        has_meta: bool,
        has_txt: bool,
        bytes: u64,
        mtime_secs: u64,
        paths: Vec<PathBuf>,
    }

    let Ok(read_dir) = fs::read_dir(cache_dir) else {
        return;
    };

    let mut groups: HashMap<String, KeyEntry> = HashMap::new();
    for entry in read_dir.take(WEB_CACHE_GC_SCAN_CAP).flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(now_secs);

        if let Some(key) = name.strip_suffix(".cache") {
            if is_cache_key_stem(key) && skip_key != Some(key) {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        if let Some((base, _rest)) = name.split_once(".tmp.") {
            let tmp_key = base
                .strip_suffix(".txt")
                .or_else(|| base.strip_suffix(".meta.json"))
                .or_else(|| base.strip_suffix(".cache"));
            if tmp_key.is_some_and(is_cache_key_stem)
                && now_secs.saturating_sub(mtime_secs) > ttl_secs.min(3600)
            {
                let _ = fs::remove_file(&path);
            }
            continue;
        }

        let (key, is_meta, is_txt) = if let Some(k) = name.strip_suffix(".meta.json") {
            (k, true, false)
        } else if let Some(k) = name.strip_suffix(".txt") {
            (k, false, true)
        } else {
            continue;
        };
        if !is_cache_key_stem(key) {
            continue;
        }

        let grp = groups.entry(key.to_string()).or_insert_with(|| KeyEntry {
            has_meta: false,
            has_txt: false,
            bytes: 0,
            mtime_secs,
            paths: Vec::new(),
        });
        grp.has_meta |= is_meta;
        grp.has_txt |= is_txt;
        grp.bytes = grp.bytes.saturating_add(meta.len());
        grp.mtime_secs = grp.mtime_secs.max(mtime_secs);
        grp.paths.push(path);
    }

    let mut total_bytes: u64 = 0;
    let mut survivors: Vec<(String, KeyEntry)> = Vec::new();
    for (key, grp) in groups {
        let is_skipped = skip_key == Some(key.as_str());
        let age = now_secs.saturating_sub(grp.mtime_secs);
        let expired = age > ttl_secs;
        let orphan = (!grp.has_meta || !grp.has_txt) && age > 60;
        if !is_skipped && (expired || orphan) {
            for p in grp.paths {
                let _ = fs::remove_file(p);
            }
        } else {
            total_bytes = total_bytes.saturating_add(grp.bytes);
            survivors.push((key, grp));
        }
    }

    if total_bytes > max_total_bytes {
        survivors.sort_by(|a, b| a.1.mtime_secs.cmp(&b.1.mtime_secs).then_with(|| a.0.cmp(&b.0)));
        for (key, grp) in survivors {
            if total_bytes <= max_total_bytes {
                break;
            }
            if skip_key == Some(key.as_str()) {
                continue;
            }
            for p in grp.paths {
                let _ = fs::remove_file(p);
            }
            total_bytes = total_bytes.saturating_sub(grp.bytes);
        }
    }
}

#[derive(Debug, Clone)]
pub struct FetchOptions {
    pub url: String,
    pub raw: bool,
    pub fresh: bool,
    pub keep_links: bool,
    pub max_chars: Option<usize>,
    pub lines: Option<(usize, usize)>,
    pub find: Option<String>,
    pub section: Option<String>,
    pub query: Option<String>,
    pub timeout_ms: Option<u64>,
    pub out_file: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct FetchResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub web_tag: String,
    pub elapsed_ms: u128,
    pub source_ref: Option<SourceRef>,
    pub original_bytes: usize,
    pub from_cache: bool,
}

fn is_ip_allowed(ip: IpAddr, policy: SsrfPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            if v4.is_loopback() {
                return policy == SsrfPolicy::LoopbackOnly;
            }
            let blocked_common = oct[0] == 0 // 0.0.0.0/8 ("this network")
                || oct[0] == 10 // RFC1918 10.0.0.0/8
                || (oct[0] == 100 && (oct[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
                || (oct[0] == 169 && oct[1] == 254) // Link-local / IMDS 169.254.0.0/16
                || (oct[0] == 172 && (oct[1] & 0xf0) == 16) // RFC1918 172.16.0.0/12
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0) // IETF Protocol Assignments 192.0.0.0/24
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2) // TEST-NET-1
                || (oct[0] == 192 && oct[1] == 168) // RFC1918 192.168.0.0/16
                || (oct[0] == 198 && (oct[1] & 0xfe) == 18) // Benchmarking 198.18.0.0/15
                || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100) // TEST-NET-2
                || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113) // TEST-NET-3
                || oct[0] >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation();
            !blocked_common
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return policy == SsrfPolicy::LoopbackOnly;
            }
            let seg = v6.segments();
            let is_v4_mapped = v6.to_ipv4_mapped().is_some()
                || (seg[0] == 0
                    && seg[1] == 0
                    && seg[2] == 0
                    && seg[3] == 0
                    && seg[4] == 0
                    && seg[5] == 0xffff);
            let is_v4_compat = seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0;
            let blocked_common = v6.is_unspecified()
                || v6.is_multicast()
                || is_v4_mapped // ::ffff:0:0/96
                || is_v4_compat // ::/96
                || (seg[0] == 0x0064 && seg[1] == 0xff9b) // NAT64 64:ff9b::/96 & 64:ff9b:1::/48
                || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // 100::/64 discard
                || (seg[0] == 0x2001 && seg[1] == 0) // Teredo 2001::/32
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // Documentation 2001:db8::/32
                || seg[0] == 0x2002 // 6to4 2002::/16
                || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
                || (seg[0] & 0xffc0) == 0xfec0; // Site-local fec0::/10
            !blocked_common
        }
    }
}

fn is_disallowed_hostname(host: &str, policy: SsrfPolicy) -> bool {
    let low = host.trim_end_matches('.').to_ascii_lowercase();
    if low.is_empty()
        || low.ends_with(".local")
        || low.ends_with(".internal")
        || low == "metadata"
        || low.starts_with("metadata.")
    {
        return true;
    }
    if policy == SsrfPolicy::Strict && (low == "localhost" || low.ends_with(".localhost")) {
        return true;
    }
    false
}

fn is_loopback_origin(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let clean = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean == "localhost" || clean.ends_with(".localhost") {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

async fn validate_url_ssrf_with_policy(url_str: &str, policy: SsrfPolicy) -> Result<Url, String> {
    let parsed = Url::parse(url_str)
        .map_err(|_| format!("fetch: invalid URL '{url_str}' (expected http:// or https://)"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "fetch: invalid URL scheme '{}' (expected http:// or https://)",
            parsed.scheme()
        ));
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| format!("fetch: missing host in URL '{url_str}'"))?;
    if is_disallowed_hostname(host_str, policy) {
        return Err(format!(
            "[blocked by SSRF guard: host '{host_str}' is not allowed]"
        ));
    }
    let clean_ip_host = host_str.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_ip_host.parse::<IpAddr>() {
        if !is_ip_allowed(ip, policy) {
            return Err(format!(
                "[blocked by SSRF guard: IP '{ip}' is not allowed]"
            ));
        }
        return Ok(parsed);
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host_str, port))
        .await
        .map_err(|e| {
            format!("[blocked by SSRF guard: DNS lookup failed for '{host_str}': {e}]")
        })?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "[blocked by SSRF guard: DNS returned no addresses for '{host_str}']"
        ));
    }
    for addr in addrs {
        if !is_ip_allowed(addr.ip(), policy) {
            return Err(format!(
                "[blocked by SSRF guard: host '{host_str}' resolves to disallowed IP '{}']",
                addr.ip()
            ));
        }
    }
    Ok(parsed)
}

#[cfg(test)]
pub(crate) async fn validate_url_ssrf(url_str: &str, allow_local: bool) -> Result<Url, String> {
    let policy = if allow_local {
        SsrfPolicy::LoopbackOnly
    } else {
        SsrfPolicy::Strict
    };
    validate_url_ssrf_with_policy(url_str, policy).await
}

fn validate_out_target_pre_request(dst: &Path, root: Option<&Path>) -> Result<(), String> {
    if dst.as_os_str().is_empty() {
        return Err("fetch: output path is empty".to_string());
    }
    let raw = dst.to_string_lossy();
    if dst == Path::new(".")
        || dst == Path::new("..")
        || raw.ends_with('/')
        || raw.ends_with('\\')
        || raw.ends_with("/.")
        || raw.ends_with("\\.")
        || raw.ends_with("/..")
        || raw.ends_with("\\..")
    {
        return Err(format!("fetch: output target '{}' is a directory", dst.display()));
    }
    if let Some(r) = root {
        let checked = crate::shell::check_path_within_root(r, dst)?;
        if checked.file_name().is_none()
            || checked.is_dir()
            || fs::symlink_metadata(&checked).is_ok_and(|m| m.is_dir())
        {
            return Err(format!("fetch: output target '{}' is a directory", dst.display()));
        }
    } else if dst.file_name().is_none()
        || dst.is_dir()
        || fs::symlink_metadata(dst).is_ok_and(|m| m.is_dir())
    {
        return Err(format!("fetch: output target '{}' is a directory", dst.display()));
    }
    Ok(())
}

fn fail_fetch(start: Instant, err: String, exit_code: i32, web_tag: &str) -> FetchResult {
    FetchResult {
        stdout: String::new(),
        stderr: if err.ends_with('\n') || err.is_empty() { err } else { format!("{err}\n") },
        exit_code,
        web_tag: web_tag.to_string(),
        elapsed_ms: start.elapsed().as_millis(),
        source_ref: None,
        original_bytes: 0,
        from_cache: false,
    }
}

fn build_source_ref(
    opts: &FetchOptions,
    cache_path: PathBuf,
    kind: &str,
) -> Option<SourceRef> {
    if opts.out_file.is_some() {
        return None;
    }
    let filtered = opts.section.is_some()
        || opts.find.is_some()
        || opts.lines.is_some()
        || opts.max_chars.is_some();
    Some(SourceRef {
        url: opts.url.clone(),
        cache_path: Some(cache_path),
        kind: kind.to_string(),
        query: opts.query.clone(),
        keep_links: opts.keep_links,
        filtered,
    })
}

fn arxiv_pdf_hint(url: &Url, mime: &str) -> String {
    if mime != "application/pdf" {
        return String::new();
    }
    let host = url.host_str().unwrap_or("");
    if host.eq_ignore_ascii_case("arxiv.org") || host.eq_ignore_ascii_case("www.arxiv.org") {
        if let Some(rest) = url.path().strip_prefix("/pdf/") {
            let id = rest.trim_end_matches(".pdf").trim_matches('/');
            if !id.is_empty() {
                return format!(" — tip: try `fetch https://arxiv.org/html/{id}` for clean text");
            }
        }
    }
    String::new()
}

#[cfg(test)]
pub async fn fetch_url(opts: FetchOptions) -> FetchResult {
    fetch_url_internal(opts, true, true, None).await
}

pub async fn fetch_url_with_root(opts: FetchOptions, root: Option<&Path>) -> FetchResult {
    fetch_url_internal(opts, true, true, root).await
}

async fn fetch_url_internal(
    opts: FetchOptions,
    allow_local_initial: bool,
    allow_long_url_in_hints: bool,
    root: Option<&Path>,
) -> FetchResult {
    let start = Instant::now();
    let rt = match web_runtime() {
        Ok(r) => r,
        Err(e) => return fail_fetch(start, format!("fetch: {e}"), 1, "web · error"),
    };

    if let Some(ref out_path) = opts.out_file {
        if let Err(msg) = validate_out_target_pre_request(out_path, root) {
            return fail_fetch(start, msg, 1, "web · error");
        }
    }

    if !opts.url.starts_with("http://") && !opts.url.starts_with("https://") {
        return fail_fetch(
            start,
            format!("fetch: invalid URL '{}' (expected http:// or https://)", opts.url),
            2,
            "web · invalid url",
        );
    }

    let initial_policy = if allow_local_initial {
        SsrfPolicy::LoopbackOnly
    } else {
        SsrfPolicy::Strict
    };
    let initial_url = match validate_url_ssrf_with_policy(&opts.url, initial_policy).await {
        Ok(u) => u,
        Err(msg) => return fail_fetch(start, msg, 2, "web · blocked"),
    };

    // Fast path: in-memory + local TTL disk cache (< 1 ms)
    let mut expired_cached: Option<CachedRecord> = None;
    if !opts.fresh && opts.out_file.is_none() {
        match read_cache_status(rt, &opts.url, opts.raw) {
            CacheLookup::Fresh(rec) => {
                let is_md = !opts.raw && rec.kind == "md";
                let src_ref = build_source_ref(&opts, rec.cache_path.clone(), &rec.kind);
                let mut tag = "web · cached".to_string();
                if let Some(ref tok) = rec.x_markdown_tokens {
                    tag.push_str(&format!(" · {tok} tok"));
                }
                let orig_b = rec.original_bytes.max(rec.body.len());
                return match format_fetched_body_checked(
                    rec.body,
                    &opts,
                    is_md,
                    &rec.final_url,
                    rec.is_link_hub,
                    allow_long_url_in_hints,
                ) {
                    Ok(body) => FetchResult {
                        stdout: ensure_trailing_newline(body),
                        stderr: String::new(),
                        exit_code: 0,
                        web_tag: tag,
                        elapsed_ms: start.elapsed().as_millis(),
                        source_ref: src_ref,
                        original_bytes: orig_b,
                        from_cache: true,
                    },
                    Err((code, msg)) => fail_fetch(start, msg, code, "web · filter error"),
                };
            }
            CacheLookup::Expired(rec) => {
                expired_cached = Some(rec);
            }
            CacheLookup::Miss => {}
        }
    }

    let timeout = Duration::from_millis(opts.timeout_ms.unwrap_or(DEFAULT_TOTAL_TIMEOUT_MS).max(100));
    let deadline = Instant::now() + timeout;
    let initial_is_loopback = allow_local_initial && is_loopback_origin(&initial_url);
    let mut cur_url = initial_url.clone();
    let mut cur_policy = initial_policy;
    let mut hops = 0usize;
    let mut resp = loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return fail_fetch(
                start,
                format!("fetch: {}: timed out after {}ms", opts.url, timeout.as_millis()),
                124,
                "web · timed out",
            );
        }
        let client = match cur_policy {
            SsrfPolicy::LoopbackOnly => &rt.loopback_client,
            SsrfPolicy::Strict => &rt.strict_client,
        };
        let mut req = client.request(Method::GET, cur_url.clone()).timeout(rem);
        if opts.raw {
            req = req.header(ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8");
        }
        if hops == 0 {
            if let Some(ref rec) = expired_cached {
                if let Some(ref etag) = rec.etag {
                    req = req.header(IF_NONE_MATCH, etag.as_str());
                }
            }
        }
        let r = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let reason = if e.is_timeout() {
                    format!("timed out after {}ms", timeout.as_millis())
                } else if e.is_connect() {
                    format!("connection failed: {e}")
                } else {
                    e.to_string()
                };
                return fail_fetch(
                    start,
                    format!("fetch: {}: {reason}", opts.url),
                    if e.is_timeout() { 124 } else { 1 },
                    if e.is_timeout() { "web · timed out" } else { "web · error" },
                );
            }
        };
        if r.status().is_redirection() && r.status() != StatusCode::NOT_MODIFIED {
            hops += 1;
            if hops > 5 {
                return fail_fetch(
                    start,
                    format!("fetch: {}: too many redirects (>5)", opts.url),
                    1,
                    "web · redirect error",
                );
            }
            let Some(loc) = r.headers().get(LOCATION).and_then(|v| v.to_str().ok()) else {
                break r;
            };
            let next_url = match cur_url.join(loc) {
                Ok(u) => u,
                Err(e) => {
                    return fail_fetch(
                        start,
                        format!("fetch: invalid redirect '{loc}': {e}"),
                        1,
                        "web · redirect error",
                    );
                }
            };
            let same_origin = next_url.origin() == initial_url.origin();
            let next_policy = if initial_is_loopback && same_origin {
                SsrfPolicy::LoopbackOnly
            } else {
                SsrfPolicy::Strict
            };
            if let Err(msg) = validate_url_ssrf_with_policy(next_url.as_str(), next_policy).await {
                return fail_fetch(start, msg, 2, "web · blocked");
            }
            cur_url = next_url;
            cur_policy = next_policy;
            continue;
        }
        break r;
    };

    let status = resp.status();
    let resp_etag = resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let resp_md_tokens = resp
        .headers()
        .get("x-markdown-tokens")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if status == StatusCode::NOT_MODIFIED {
        if let Some(rec) = expired_cached {
            let final_etag = resp_etag.or(rec.etag);
            let tokens = resp_md_tokens.or(rec.x_markdown_tokens);
            let orig_b = rec.original_bytes.max(rec.body.len());
            let cache_path = write_cache(
                rt,
                &opts.url,
                &rec.final_url,
                opts.raw,
                200,
                orig_b,
                &rec.kind,
                final_etag,
                tokens.clone(),
                rec.is_link_hub,
                &rec.body,
            );
            let is_md = !opts.raw && rec.kind == "md";
            let src_ref = build_source_ref(&opts, cache_path, &rec.kind);
            let mut web_tag = "web · 304 cached".to_string();
            if let Some(ref tok) = tokens {
                web_tag.push_str(&format!(" · {tok} tok"));
            }
            return match format_fetched_body_checked(
                rec.body,
                &opts,
                is_md,
                &rec.final_url,
                rec.is_link_hub,
                allow_long_url_in_hints,
            ) {
                Ok(out_body) => FetchResult {
                    stdout: ensure_trailing_newline(out_body),
                    stderr: String::new(),
                    exit_code: 0,
                    web_tag,
                    elapsed_ms: start.elapsed().as_millis(),
                    source_ref: src_ref,
                    original_bytes: orig_b,
                    from_cache: true,
                },
                Err((code, msg)) => fail_fetch(start, msg, code, "web · filter error"),
            };
        }
    }
    let content_type_raw = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mime = content_type_raw
        .as_deref()
        .map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let charset = content_type_raw
        .as_deref()
        .and_then(extract_content_type_charset);

    if !status.is_success() {
        if opts.out_file.is_none() && !is_binary_mime(&mime) {
            if let Ok((raw_bytes, truncated_err)) = read_bounded_text_body(&mut resp).await {
                let has_nul = memchr::memchr(0, &raw_bytes[..raw_bytes.len().min(8192)]).is_some();
                if !has_nul {
                    let mut raw_text = decode_http_text(&raw_bytes, charset.as_deref());
                    let is_json_err = !looks_like_html(&raw_text)
                        && ((is_json_mime(&mime)
                            && raw_text
                                .trim_start_matches('\u{FEFF}')
                                .trim_start()
                                .starts_with(['{', '[']))
                            || is_json_payload(&raw_text));
                    if is_json_err {
                        let original_bytes = raw_bytes.len();
                        if truncated_err {
                            raw_text.push_str("\n\n[stream capped at 2MB]");
                        }
                        let final_url_str = cur_url.as_str().to_string();
                        return match format_fetched_body_checked(
                            raw_text,
                            &opts,
                            false,
                            &final_url_str,
                            false,
                            allow_long_url_in_hints,
                        ) {
                            Ok(out_body) => FetchResult {
                                stdout: ensure_trailing_newline(out_body),
                                stderr: format!("fetch: HTTP {} for {}\n", status.as_u16(), opts.url),
                                exit_code: 1,
                                web_tag: format!("web · HTTP {} json", status.as_u16()),
                                elapsed_ms: start.elapsed().as_millis(),
                                source_ref: None,
                                original_bytes,
                                from_cache: false,
                            },
                            Err((code, msg)) => fail_fetch(start, msg, code, "web · filter error"),
                        };
                    }
                }
            }
        }
        let status_notice = match status.as_u16() {
            401 => Some((
                "[unauthorized: HTTP 401 (authentication required)]\n".to_string(),
                1,
                "web · HTTP 401".to_string(),
            )),
            429 => {
                let ra = resp
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|v| !v.is_empty());
                let msg = match ra {
                    Some(v) => format!("[rate-limited: HTTP 429 (Retry-After: {v})]\n"),
                    None => "[rate-limited: HTTP 429 (retry later)]\n".to_string(),
                };
                Some((msg, 1, "web · HTTP 429".to_string()))
            }
            503 => Some((
                "[service unavailable: HTTP 503 (server overloaded or in maintenance)]\n"
                    .to_string(),
                1,
                "web · HTTP 503".to_string(),
            )),
            code if is_block_status(status) => Some((
                format!(
                    "[blocked: HTTP {code} / JS-rendered or bot-protected — use a real browser]\n"
                ),
                2,
                "web · blocked".to_string(),
            )),
            _ => None,
        };
        if let Some((stdout, exit_code, web_tag)) = status_notice {
            return FetchResult {
                stdout,
                stderr: String::new(),
                exit_code,
                web_tag,
                elapsed_ms: start.elapsed().as_millis(),
                source_ref: None,
                original_bytes: 0,
                from_cache: false,
            };
        }
        return fail_fetch(
            start,
            format!("fetch: HTTP {} for {}", status.as_u16(), opts.url),
            1,
            &format!("web · HTTP {}", status.as_u16()),
        );
    }

    // Dedicated raw-byte streaming path for `-o` regardless of MIME type.
    if let Some(out_path) = opts.out_file {
        let mut atomic = match SafeAtomicFile::create(&out_path, root, true) {
            Ok(f) => f,
            Err(e) => {
                return fail_fetch(
                    start,
                    format!("fetch: failed to prepare '{}': {e}", out_path.display()),
                    1,
                    "web · error",
                );
            }
        };
        let mut total_written = 0usize;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if total_written + chunk.len() > MAX_BINARY_SAVE_BYTES {
                        drop(atomic);
                        return fail_fetch(
                            start,
                            format!(
                                "fetch: download exceeded {} limit",
                                format_bytes(MAX_BINARY_SAVE_BYTES)
                            ),
                            1,
                            "web · too large",
                        );
                    }
                    if let Err(e) = atomic.write_all(&chunk) {
                        drop(atomic);
                        return fail_fetch(start, format!("fetch: write error: {e}"), 1, "web · error");
                    }
                    total_written += chunk.len();
                }
                Ok(None) => break,
                Err(e) => {
                    drop(atomic);
                    return fail_fetch(start, format!("fetch: stream error: {e}"), 1, "web · error");
                }
            }
        }
        let saved_path = match atomic.commit() {
            Ok(p) => p,
            Err(e) => {
                return fail_fetch(
                    start,
                    format!("fetch: failed to finalize '{}': {e}", out_path.display()),
                    1,
                    "web · error",
                );
            }
        };
        let sz = format_bytes(total_written);
        return FetchResult {
            stdout: format!("[saved: {mime}, {sz} -> {}]\n", saved_path.display()),
            stderr: String::new(),
            exit_code: 0,
            web_tag: format!("web · saved {sz}"),
            elapsed_ms: start.elapsed().as_millis(),
            source_ref: None,
            original_bytes: total_written,
            from_cache: false,
        };
    }

    if is_binary_mime(&mime) {
        let size_str = resp
            .content_length()
            .map(|n| format_bytes(n as usize))
            .unwrap_or_else(|| "unknown size".to_string());
        let tip = arxiv_pdf_hint(&cur_url, &mime);
        return FetchResult {
            stdout: format!("[binary: {mime}, {size_str} — pass -o <path> to save{tip}]\n"),
            stderr: String::new(),
            exit_code: 0,
            web_tag: format!("web · binary {size_str}"),
            elapsed_ms: start.elapsed().as_millis(),
            source_ref: None,
            original_bytes: 0,
            from_cache: false,
        };
    }

    // Stream text/HTML body up to 2 MiB
    let (raw_bytes, truncated_stream) = match read_bounded_text_body(&mut resp).await {
        Ok(res) => res,
        Err(e) => {
            return fail_fetch(
                start,
                format!("fetch: stream error for {}: {e}", opts.url),
                1,
                "web · error",
            );
        }
    };

    let original_bytes = raw_bytes.len();
    // Catch mislabeled binary responses via NUL byte scan in the first 8 KB.
    if !opts.raw && memchr::memchr(0, &raw_bytes[..raw_bytes.len().min(8192)]).is_some() {
        let sz = format_bytes(original_bytes);
        let tip = arxiv_pdf_hint(&cur_url, &mime);
        return FetchResult {
            stdout: format!("[binary: {mime}, {size_str} — pass -o <path> to save{tip}]\n", size_str = sz),
            stderr: String::new(),
            exit_code: 0,
            web_tag: format!("web · binary {sz}"),
            elapsed_ms: start.elapsed().as_millis(),
            source_ref: None,
            original_bytes,
            from_cache: false,
        };
    }

    let raw_text = decode_http_text(&raw_bytes, charset.as_deref());
    let is_html = is_html_mime(&mime) || looks_like_html(&raw_text);
    let is_json = mime == "application/json" || mime.ends_with("+json");
    let final_url_str = cur_url.as_str().to_string();

    if is_html && !opts.raw {
        let html_for_distill = raw_text.clone();
        let distilled = tokio::task::spawn_blocking(move || distill_html_rich(&html_for_distill))
            .await
            .unwrap_or_else(|e| Err(format!("distill task failed: {e}")));

        match distilled {
            Ok(rich) => {
                let body_no_title = strip_leading_title_chars(&rich.md);
                let md = rich.md;
                let mut kind_tag = "md";

                if rich.used_json_ld {
                    kind_tag = "json-ld";
                } else if body_no_title < 80
                    && (looks_like_js_or_bot_wall(status, &raw_text, &md) || rich.has_spa_markers)
                {
                    let mut summary = String::new();
                    if !rich.title.is_empty() {
                        summary.push_str(&format!("# {}\n", rich.title));
                    }
                    if !rich.meta_desc.is_empty() {
                        summary.push_str(&format!("{}\n", rich.meta_desc));
                    }
                    summary.push_str(&format!(
                        "[blocked: HTTP {} / JS-rendered SPA or bot-protected — use a real browser]\n",
                        status.as_u16()
                    ));
                    return FetchResult {
                        stdout: summary,
                        stderr: String::new(),
                        exit_code: 2,
                        web_tag: "web · blocked".to_string(),
                        elapsed_ms: start.elapsed().as_millis(),
                        source_ref: None,
                        original_bytes,
                        from_cache: false,
                    };
                } else if looks_like_js_or_bot_wall(status, &raw_text, &md) {
                    return FetchResult {
                        stdout: format!(
                            "[blocked: HTTP {} / JS-rendered or bot-protected — use a real browser]\n",
                            status.as_u16()
                        ),
                        stderr: String::new(),
                        exit_code: 2,
                        web_tag: "web · blocked".to_string(),
                        elapsed_ms: start.elapsed().as_millis(),
                        source_ref: None,
                        original_bytes,
                        from_cache: false,
                    };
                }

                let mut canonical_md = canonicalize_md_links(&md, &cur_url);
                if truncated_stream {
                    canonical_md.push_str("\n\n[stream capped at 2MB]");
                }
                let hub = is_link_hub(&final_url_str, &canonical_md);

                let cache_path = write_cache(
                    rt,
                    &opts.url,
                    &final_url_str,
                    false,
                    status.as_u16(),
                    original_bytes,
                    "md",
                    resp_etag.clone(),
                    resp_md_tokens.clone(),
                    hub,
                    &canonical_md,
                );

                let mut web_tag = format!(
                    "web · {} -> {} {kind_tag}",
                    format_bytes(original_bytes),
                    format_bytes(canonical_md.len())
                );
                if let Some(ref tok) = resp_md_tokens {
                    web_tag.push_str(&format!(" · {tok} tok"));
                }
                let src_ref = build_source_ref(&opts, cache_path, "md");
                match format_fetched_body_checked(
                    canonical_md,
                    &opts,
                    true,
                    &final_url_str,
                    hub,
                    allow_long_url_in_hints,
                ) {
                    Ok(out_body) => FetchResult {
                        stdout: ensure_trailing_newline(out_body),
                        stderr: String::new(),
                        exit_code: 0,
                        web_tag,
                        elapsed_ms: start.elapsed().as_millis(),
                        source_ref: src_ref,
                        original_bytes,
                        from_cache: false,
                    },
                    Err((code, msg)) => fail_fetch(start, msg, code, "web · filter error"),
                }
            }
            Err(e) => fail_fetch(start, format!("fetch: HTML conversion error: {e}"), 1, "web · error"),
        }
    } else {
        if !opts.raw && !is_json && looks_like_js_or_bot_wall(status, &raw_text, &raw_text) {
            return FetchResult {
                stdout: format!(
                    "[blocked: HTTP {} / JS-rendered or bot-protected — use a real browser]\n",
                    status.as_u16()
                ),
                stderr: String::new(),
                exit_code: 2,
                web_tag: "web · blocked".to_string(),
                elapsed_ms: start.elapsed().as_millis(),
                source_ref: None,
                original_bytes,
                from_cache: false,
            };
        }

        let kind = passthrough_kind(&mime, opts.raw);
        let is_md = !opts.raw && kind == "md";
        let mut text = if is_md {
            canonicalize_md_links(&raw_text, &cur_url)
        } else {
            raw_text
        };
        if truncated_stream {
            text.push_str("\n\n[stream capped at 2MB]");
        }
        let hub = is_md && is_link_hub(&final_url_str, &text);

        let cache_path = write_cache(
            rt,
            &opts.url,
            &final_url_str,
            opts.raw,
            status.as_u16(),
            original_bytes,
            kind,
            resp_etag,
            resp_md_tokens.clone(),
            hub,
            &text,
        );

        let mut web_tag = format!("web · {} {}", format_bytes(text.len()), kind);
        if let Some(ref tok) = resp_md_tokens {
            web_tag.push_str(&format!(" · {tok} tok"));
        }
        let src_ref = build_source_ref(&opts, cache_path, kind);
        match format_fetched_body_checked(
            text,
            &opts,
            is_md,
            &final_url_str,
            hub,
            allow_long_url_in_hints,
        ) {
            Ok(out_body) => FetchResult {
                stdout: ensure_trailing_newline(out_body),
                stderr: String::new(),
                exit_code: 0,
                web_tag,
                elapsed_ms: start.elapsed().as_millis(),
                source_ref: src_ref,
                original_bytes,
                from_cache: false,
            },
            Err((code, msg)) => fail_fetch(start, msg, code, "web · filter error"),
        }
    }
}

async fn read_bounded_text_body(resp: &mut reqwest::Response) -> Result<(Vec<u8>, bool), reqwest::Error> {
    let mut raw_bytes = Vec::new();
    let mut truncated_stream = false;
    while let Some(chunk) = resp.chunk().await? {
        let remaining = MAX_TEXT_BODY_BYTES.saturating_sub(raw_bytes.len());
        if remaining == 0 {
            truncated_stream = true;
            break;
        }
        if chunk.len() > remaining {
            raw_bytes.extend_from_slice(&chunk[..remaining]);
            truncated_stream = true;
            break;
        }
        raw_bytes.extend_from_slice(&chunk);
    }
    Ok((raw_bytes, truncated_stream))
}

fn is_json_mime(mime: &str) -> bool {
    mime == "application/json" || mime.ends_with("+json")
}

fn is_json_payload(s: &str) -> bool {
    let trimmed = s.trim().trim_start_matches('\u{FEFF}').trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}'))
        && !(trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return false;
    }
    serde_json::from_str::<Value>(trimmed).is_ok()
}

fn is_block_status(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        401 | 403 | 429 | 503
    )
}

fn extract_content_type_charset(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("charset") {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn decode_http_text(raw_bytes: &[u8], charset: Option<&str>) -> String {
    if let Some(label) = charset {
        if let Some(enc) = encoding_rs::Encoding::for_label(label.as_bytes()) {
            if enc != encoding_rs::UTF_8 {
                let (decoded, _, _) = enc.decode(raw_bytes);
                return decoded.into_owned();
            }
        }
    }
    if let Some((enc, bom_len)) = encoding_rs::Encoding::for_bom(raw_bytes) {
        if enc != encoding_rs::UTF_8 {
            let (decoded, _, _) = enc.decode(&raw_bytes[bom_len..]);
            return decoded.into_owned();
        }
    }
    String::from_utf8_lossy(raw_bytes).into_owned()
}

fn is_binary_mime(mime: &str) -> bool {
    mime.starts_with("image/")
        || mime.starts_with("video/")
        || mime.starts_with("audio/")
        || mime.starts_with("font/")
        || matches!(
            mime,
            "application/pdf"
                | "application/octet-stream"
                | "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-tar"
                | "application/x-7z-compressed"
                | "application/x-bzip2"
                | "application/x-xz"
                | "application/java-archive"
                | "application/vnd.ms-excel"
                | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                | "application/wasm"
        )
}

fn is_html_mime(mime: &str) -> bool {
    matches!(mime, "text/html" | "application/xhtml+xml")
}

fn looks_like_html(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{FEFF}').trim_start();
    let head: String = trimmed.chars().take(64).collect();
    let lower = head.to_ascii_lowercase();
    lower.starts_with("<!doctype html") || lower.starts_with("<html")
}

fn passthrough_kind(mime: &str, raw: bool) -> &'static str {
    if raw {
        return "raw";
    }
    if mime == "text/markdown" || mime == "text/x-markdown" {
        "md"
    } else if mime == "application/json" || mime.ends_with("+json") {
        "json"
    } else if mime == "application/xml" || mime == "text/xml" || mime.ends_with("+xml") {
        "xml"
    } else {
        "text"
    }
}

struct DistilledHtml {
    md: String,
    title: String,
    meta_desc: String,
    used_json_ld: bool,
    has_spa_markers: bool,
}

struct SkipHiddenAndChromeHandler;

impl ElementHandler for SkipHiddenAndChromeHandler {
    fn handle(&self, handlers: &dyn Handlers, element: &Element) -> Option<HandlerResult> {
        let is_hidden = element.node.attr("hidden").is_some()
            || element
                .node
                .attr("aria-hidden")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if is_hidden {
            return None;
        }
        if let Some(role) = element.node.attr("role") {
            let low = role.trim().to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "navigation" | "banner" | "contentinfo" | "complementary" | "dialog" | "alertdialog"
            ) {
                return None;
            }
        }
        handlers.fallback(element)
    }
}

fn node_text_preview(node: &Node<'_>) -> String {
    let mut out = String::new();
    let mut stack: Vec<(Node<'_>, usize)> = vec![(node.clone(), 0)];
    while let Some((cur, depth)) = stack.pop() {
        if out.len() > 512 {
            break;
        }
        if let Some(t) = cur.text() {
            out.push_str(&t);
            continue;
        }
        if depth >= MAX_DOM_DEPTH {
            continue;
        }
        let mut children = Vec::new();
        let mut child = cur.first_child();
        while let Some(c) = child {
            children.push(c.clone());
            child = c.next_sibling();
        }
        for c in children.into_iter().rev() {
            stack.push((c, depth + 1));
        }
    }
    out
}

fn extract_json_ld_fields(
    root: &Value,
    headline: &mut Option<String>,
    article: &mut Option<String>,
    desc: &mut Option<String>,
) {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0)];
    while let Some((val, depth)) = stack.pop() {
        if depth > 64 {
            continue;
        }
        match val {
            Value::Object(map) => {
                if headline.is_none() {
                    if let Some(h) = map
                        .get("headline")
                        .or_else(|| map.get("name"))
                        .and_then(|v| v.as_str())
                    {
                        let c = collapse_whitespace_single_line(h);
                        if !c.is_empty() {
                            *headline = Some(c);
                        }
                    }
                }
                if let Some(ab) = map.get("articleBody").and_then(|v| v.as_str()) {
                    let c = ab.trim();
                    if article.as_ref().is_none_or(|prev| c.len() > prev.len()) {
                        *article = Some(c.to_string());
                    }
                }
                if desc.is_none() {
                    if let Some(d) = map.get("description").and_then(|v| v.as_str()) {
                        let c = collapse_whitespace_single_line(d);
                        if !c.is_empty() {
                            *desc = Some(c);
                        }
                    }
                }
                for v in map.values() {
                    if matches!(v, Value::Object(_) | Value::Array(_)) {
                        stack.push((v, depth + 1));
                    }
                }
            }
            Value::Array(arr) => {
                for v in arr.iter().rev() {
                    if matches!(v, Value::Object(_) | Value::Array(_)) {
                        stack.push((v, depth + 1));
                    }
                }
            }
            _ => {}
        }
    }
}

struct DomScan<'a> {
    title: String,
    meta_desc: String,
    json_ld_article: Option<String>,
    json_ld_headline: Option<String>,
    main_tag: Option<Node<'a>>,
    role_main: Option<Node<'a>>,
    content_id: Option<Node<'a>>,
    first_article: Option<Node<'a>>,
    substantial_articles: usize,
    body_tag: Option<Node<'a>>,
    has_spa_root_id: bool,
    script_count: usize,
}

fn scan_dom<'a>(root: &Node<'a>, acc: &mut DomScan<'a>) {
    let mut stack: Vec<(Node<'a>, usize)> = vec![(root.clone(), 0)];
    while let Some((node, depth)) = stack.pop() {
        if let Some(tag) = node.tag_name() {
            match tag {
                "title" if acc.title.is_empty() => {
                    acc.title = collapse_whitespace_single_line(&node_text_preview(&node));
                }
                "meta" => {
                    let name = node
                        .attr("name")
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    let prop = node
                        .attr("property")
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    if (name == "description" || prop == "og:description")
                        && acc.meta_desc.is_empty()
                    {
                        if let Some(c) = node.attr("content") {
                            acc.meta_desc = collapse_whitespace_single_line(&c);
                        }
                    }
                }
                "script" => {
                    acc.script_count += 1;
                    if node
                        .attr("type")
                        .is_some_and(|t| t.eq_ignore_ascii_case("application/ld+json"))
                    {
                        let mut raw = String::new();
                        let mut ch = node.first_child();
                        while let Some(n) = ch {
                            if let Some(t) = n.text() {
                                raw.push_str(&t);
                            }
                            ch = n.next_sibling();
                        }
                        if let Ok(val) = serde_json::from_str::<Value>(raw.trim()) {
                            let mut ld_desc = None;
                            extract_json_ld_fields(
                                &val,
                                &mut acc.json_ld_headline,
                                &mut acc.json_ld_article,
                                &mut ld_desc,
                            );
                            if acc.meta_desc.is_empty() {
                                if let Some(d) = ld_desc {
                                    acc.meta_desc = d;
                                }
                            }
                        }
                    }
                }
                "main" if acc.main_tag.is_none() => acc.main_tag = Some(node.clone()),
                "body" if acc.body_tag.is_none() => acc.body_tag = Some(node.clone()),
                "article" if node_text_preview(&node).trim().len() >= 40 => {
                    acc.substantial_articles += 1;
                    if acc.first_article.is_none() {
                        acc.first_article = Some(node.clone());
                    }
                }
                _ => {}
            }
            if acc.role_main.is_none()
                && node
                    .attr("role")
                    .is_some_and(|r| r.eq_ignore_ascii_case("main"))
            {
                acc.role_main = Some(node.clone());
            }
            if let Some(id_attr) = node.attr("id") {
                let low = id_attr.to_ascii_lowercase();
                if matches!(low.as_str(), "root" | "__next" | "app") {
                    acc.has_spa_root_id = true;
                }
                if acc.content_id.is_none()
                    && matches!(
                        low.as_str(),
                        "content" | "main-content" | "main" | "mw-content-text"
                    )
                {
                    acc.content_id = Some(node.clone());
                }
            }
        }

        if depth >= MAX_DOM_DEPTH {
            continue;
        }
        let mut children = Vec::new();
        let mut child = node.first_child();
        while let Some(c) = child {
            children.push(c.clone());
            child = c.next_sibling();
        }
        for c in children.into_iter().rev() {
            stack.push((c, depth + 1));
        }
    }
}

fn tree_exceeds_max_depth(root: &Node<'_>, max_depth: usize) -> bool {
    let mut stack: Vec<(Node<'_>, usize)> = vec![(root.clone(), 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return true;
        }
        let mut child = node.first_child();
        while let Some(c) = child {
            stack.push((c.clone(), depth + 1));
            child = c.next_sibling();
        }
    }
    false
}

fn is_void_html_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn push_html_escaped(out: &mut String, s: &str, for_attr: bool) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if for_attr => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
}

fn serialize_depth_bounded_html(root: &Node<'_>, max_depth: usize) -> String {
    enum WalkFrame<'a> {
        Enter(Node<'a>, usize),
        Close(String),
        Space,
    }

    let mut out = String::new();
    let mut stack: Vec<WalkFrame<'_>> = vec![WalkFrame::Enter(root.clone(), 0)];
    while let Some(frame) = stack.pop() {
        if out.len() >= MAX_BOUNDED_HTML_BYTES {
            break;
        }
        match frame {
            WalkFrame::Close(tag) => {
                out.push_str("</");
                out.push_str(&tag);
                out.push('>');
            }
            WalkFrame::Space => {
                if !out.ends_with([' ', '\n']) {
                    out.push(' ');
                }
            }
            WalkFrame::Enter(node, depth) => match node.node_type() {
                NodeType::Document => {
                    let mut children = Vec::new();
                    let mut c = node.first_child();
                    while let Some(ch) = c {
                        children.push(ch.clone());
                        c = ch.next_sibling();
                    }
                    for ch in children.into_iter().rev() {
                        stack.push(WalkFrame::Enter(ch, depth));
                    }
                }
                NodeType::Text => {
                    if let Some(t) = node.text() {
                        let rem = MAX_BOUNDED_HTML_BYTES.saturating_sub(out.len());
                        if t.len() <= rem {
                            push_html_escaped(&mut out, &t, false);
                        } else {
                            let cut = output::floor_char_boundary(&t, rem);
                            push_html_escaped(&mut out, &t[..cut], false);
                        }
                    }
                }
                NodeType::Element => {
                    let Some(tag_raw) = node.tag_name() else {
                        continue;
                    };
                    let tag = tag_raw.to_ascii_lowercase();
                    if matches!(
                        tag.as_str(),
                        "style" | "noscript" | "template" | "iframe" | "svg"
                    ) {
                        continue;
                    }
                    if tag == "script" {
                        if node
                            .attr("type")
                            .is_some_and(|t| t.eq_ignore_ascii_case("application/ld+json"))
                        {
                            out.push_str("<script type=\"application/ld+json\">");
                            let mut c = node.first_child();
                            while let Some(ch) = c {
                                if let Some(t) = ch.text() {
                                    out.push_str(&t);
                                }
                                c = ch.next_sibling();
                            }
                            out.push_str("</script>");
                        }
                        continue;
                    }
                    if depth < max_depth {
                        out.push('<');
                        out.push_str(&tag);
                        for (attr_name, attr_val) in node.attrs().iter() {
                            out.push(' ');
                            out.push_str(attr_name);
                            out.push_str("=\"");
                            push_html_escaped(&mut out, attr_val, true);
                            out.push('"');
                        }
                        out.push('>');
                        if !is_void_html_tag(&tag) {
                            stack.push(WalkFrame::Close(tag));
                            let mut children = Vec::new();
                            let mut c = node.first_child();
                            while let Some(ch) = c {
                                children.push(ch.clone());
                                c = ch.next_sibling();
                            }
                            for ch in children.into_iter().rev() {
                                stack.push(WalkFrame::Enter(ch, depth + 1));
                            }
                        }
                    } else {
                        // Flatten elements deeper than `max_depth` while preserving inner text
                        let is_block = matches!(
                            tag.as_str(),
                            "div"
                                | "p"
                                | "section"
                                | "article"
                                | "li"
                                | "h1"
                                | "h2"
                                | "h3"
                                | "h4"
                                | "h5"
                                | "h6"
                                | "tr"
                                | "blockquote"
                                | "pre"
                        );
                        if is_block {
                            stack.push(WalkFrame::Space);
                        }
                        let mut children = Vec::new();
                        let mut c = node.first_child();
                        while let Some(ch) = c {
                            children.push(ch.clone());
                            c = ch.next_sibling();
                        }
                        for ch in children.into_iter().rev() {
                            stack.push(WalkFrame::Enter(ch, depth));
                        }
                        if is_block {
                            stack.push(WalkFrame::Space);
                        }
                    }
                }
                NodeType::Comment | NodeType::Doctype | NodeType::ProcessingInstruction => {}
            },
        }
    }
    out
}

fn strip_leading_title_chars(md: &str) -> usize {
    let mut lines = md.lines();
    let first = lines.next().unwrap_or("");
    let body = if first.starts_with("# ") {
        lines.collect::<Vec<_>>().join("\n")
    } else {
        md.to_string()
    };
    body.trim().chars().count()
}

/// Converts HTML to clean, compact Markdown, filtering ARIA/hidden chrome and multi-`<article>` threads cleanly.
fn distill_html_rich(html: &str) -> Result<DistilledHtml, String> {
    let converter = HtmlToMarkdown::builder()
        .skip_tags(vec![
            "script", "style", "nav", "header", "footer", "aside", "svg", "noscript", "iframe",
            "template",
        ])
        .add_handler(
            vec![
                "div", "section", "ul", "ol", "span", "p", "form", "dialog", "table", "a", "button",
            ],
            SkipHiddenAndChromeHandler,
        )
        .build();

    let parsed_raw = converter
        .html_to_tree(html)
        .map_err(|e| format!("html parse error: {e}"))?;
    let parsed = if tree_exceeds_max_depth(&parsed_raw.root(), MAX_DOM_DEPTH) {
        let bounded_html = serialize_depth_bounded_html(&parsed_raw.root(), MAX_DOM_DEPTH);
        drop(parsed_raw);
        converter
            .html_to_tree(&bounded_html)
            .map_err(|e| format!("html parse error: {e}"))?
    } else {
        parsed_raw
    };
    let root = parsed.root();
    let mut scan = DomScan {
        title: String::new(),
        meta_desc: String::new(),
        json_ld_article: None,
        json_ld_headline: None,
        main_tag: None,
        role_main: None,
        content_id: None,
        first_article: None,
        substantial_articles: 0,
        body_tag: None,
        has_spa_root_id: false,
        script_count: 0,
    };
    scan_dom(&root, &mut scan);

    let mut md = String::new();
    if let Some(ref main_node) = scan.main_tag {
        md = converter.convert(main_node).unwrap_or_default();
    }
    if md.trim().len() < 80 {
        if let Some(ref role_main) = scan.role_main {
            let rm_md = converter.convert(role_main).unwrap_or_default();
            if rm_md.trim().len() > md.trim().len() {
                md = rm_md;
            }
        }
    }
    if md.trim().len() < 80 {
        if let Some(ref cid_node) = scan.content_id {
            let cid_md = converter.convert(cid_node).unwrap_or_default();
            if cid_md.trim().len() > md.trim().len() {
                md = cid_md;
            }
        }
    }
    // Only zoom to single <article> if this is NOT a multi-article list/thread (comments 2..N)!
    if md.trim().len() < 80 && scan.substantial_articles <= 1 {
        if let Some(ref article_node) = scan.first_article {
            let art_md = converter.convert(article_node).unwrap_or_default();
            if art_md.trim().len() > md.trim().len() {
                md = art_md;
            }
        }
    }
    if md.trim().len() < 80 {
        if let Some(ref body_node) = scan.body_tag {
            let body_md = converter.convert(body_node).unwrap_or_default();
            if body_md.trim().len() > md.trim().len() {
                md = body_md;
            }
        }
    }
    if md.trim().is_empty() {
        md = converter.convert(&parsed).unwrap_or_default();
    }

    let mut compact = compact_markdown(&md);
    if !scan.title.is_empty() && !compact.starts_with("# ") {
        if compact.is_empty() {
            compact = format!("# {}", scan.title);
        } else {
            compact = format!("# {}\n\n{compact}", scan.title);
        }
    }
    let has_spa_markers = scan.has_spa_root_id || scan.script_count >= 2;
    let mut used_json_ld = false;
    if strip_leading_title_chars(&compact) < 80 && has_spa_markers {
        if let Some(ref article_body) = scan.json_ld_article {
            if article_body.chars().count() >= 200 {
                let hdr = scan
                    .json_ld_headline
                    .as_deref()
                    .or(if scan.title.is_empty() { None } else { Some(scan.title.as_str()) });
                compact = match hdr {
                    Some(h) => format!("# {h}\n\n{article_body}"),
                    None => article_body.clone(),
                };
                used_json_ld = true;
            }
        }
    }
    Ok(DistilledHtml {
        md: compact,
        title: scan.title,
        meta_desc: scan.meta_desc,
        used_json_ld,
        has_spa_markers,
    })
}

#[cfg(test)]
pub fn distill_html(html: &str) -> Result<String, String> {
    Ok(distill_html_rich(html)?.md)
}

fn collapse_whitespace_single_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn compact_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut blank_run = 0usize;
    for raw_line in input.lines() {
        let line = raw_line.trim_end();
        if line.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !out.is_empty() {
                out.push('\n');
            }
        } else {
            blank_run = 0;
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(line);
        }
    }
    out.trim().to_string()
}

pub fn looks_like_js_or_bot_wall(status: StatusCode, raw_html: &str, cleaned: &str) -> bool {
    if is_json_payload(raw_html) {
        return false;
    }
    if is_block_status(status) {
        return true;
    }
    if cleaned.trim().chars().count() >= 250 {
        return false;
    }
    let hay = format!(
        "{}\n{}",
        raw_html.to_ascii_lowercase(),
        cleaned.to_ascii_lowercase()
    );
    const MARKERS: &[&str] = &[
        "just a moment",
        "enable javascript",
        "checking your browser",
        "cf-browser-verification",
        "cf-challenge",
        "captcha",
        "access denied",
        "attention required",
        "please turn javascript on",
        "you need to enable javascript",
        "verify you are human",
        "ddos-guard",
        "incapsula",
    ];
    MARKERS.iter().any(|m| hay.contains(m))
}

fn rewrite_links_in_md(md: &str, mut rewrite: impl FnMut(&str, &str) -> String) -> String {
    let mut out = String::with_capacity(md.len());
    let mut ft = digest::FenceTracker::default();
    for segment in md.split_inclusive('\n') {
        let (line, has_nl) = if let Some(s) = segment.strip_suffix('\n') {
            (s, true)
        } else {
            (segment, false)
        };
        if ft.feed_line(line) {
            out.push_str(line);
        } else {
            out.push_str(&digest::rewrite_md_links_line(line, &mut rewrite));
        }
        if has_nl {
            out.push('\n');
        }
    }
    out
}

fn canonicalize_md_links(md: &str, base_url: &Url) -> String {
    rewrite_links_in_md(md, |label, url_only| {
        let clean_label = label.replace(['\r', '\n'], " ");
        if url_only.is_empty()
            || url_only.starts_with('#')
            || url_only.starts_with("http://")
            || url_only.starts_with("https://")
            || url_only.starts_with("mailto:")
            || url_only.starts_with("javascript:")
        {
            format!("[{clean_label}]({url_only})")
        } else if let Ok(joined) = base_url.join(url_only) {
            format!("[{clean_label}]({})", joined.as_str())
        } else {
            format!("[{clean_label}]({url_only})")
        }
    })
}

fn is_link_hub(url: &str, md: &str) -> bool {
    let low_url = url.to_ascii_lowercase();
    let path_part = low_url.split('?').next().unwrap_or(&low_url);
    if path_part.ends_with("/llms.txt")
        || path_part.ends_with("/llms-full.txt")
        || path_part.ends_with("/sitemap.xml")
        || path_part.ends_with("/index.md")
    {
        return true;
    }

    let mut non_empty_lines = 0usize;
    let mut hub_link_lines = 0usize;
    let mut link_count = 0usize;
    let mut ft = digest::FenceTracker::default();
    for raw in md.lines() {
        let line = raw.trim();
        if ft.feed_line(raw) || line.is_empty() {
            continue;
        }
        non_empty_lines += 1;
        if line.starts_with('#') {
            continue;
        }
        let numbered_item = {
            let digits = line.bytes().take_while(|b| b.is_ascii_digit()).count();
            digits > 0 && line[digits..].starts_with(". [")
        };
        let is_hub_item_shape = line.starts_with("- [")
            || line.starts_with("* [")
            || line.starts_with("+ [")
            || line.starts_with('|')
            || line.starts_with('[')
            || numbered_item;
        if is_hub_item_shape {
            let non_frag_links = line
                .match_indices("](")
                .filter(|(idx, _)| !line[idx + 2..].trim_start().starts_with('#'))
                .count();
            if non_frag_links > 0 {
                hub_link_lines += 1;
                link_count += non_frag_links;
            }
        }
    }
    non_empty_lines > 0 && link_count >= 8 && (hub_link_lines * 100 / non_empty_lines >= 45)
}

#[cfg(test)]
pub fn strip_relative_doc_links(md: &str) -> String {
    rewrite_links_in_md(md, |label, url_only| {
        if url_only.starts_with("http://") || url_only.starts_with("https://") {
            format!("[{label}]({url_only})")
        } else {
            label.to_string()
        }
    })
}

fn is_bare_anchor_label(label: &str) -> bool {
    matches!(label.trim(), "§" | "¶" | "#" | "🔗")
}

fn hosts_same_site(u: &Url, base: &Url) -> bool {
    if u.origin() == base.origin() {
        return true;
    }
    match (u.host_str(), base.host_str()) {
        (Some(uh), Some(bh)) => {
            let ua = uh.trim_start_matches("www.").to_ascii_lowercase();
            let ba = bh.trim_start_matches("www.").to_ascii_lowercase();
            !ua.is_empty() && ua == ba
        }
        _ => false,
    }
}

fn is_bulky_action_url(u: &str) -> bool {
    u.contains("play.rust-lang.org") || (u.len() > 160 && u.bytes().filter(|&b| b == b'%').count() >= 5)
}

fn strip_doc_links_for_display(
    md: &str,
    base_url: Option<&Url>,
    link_hub: bool,
    keep_links: bool,
) -> String {
    rewrite_links_in_md(md, |label, url_only| {
        if keep_links {
            return format!("[{label}]({url_only})");
        }
        if is_bare_anchor_label(label) {
            return String::new();
        }
        if url_only.starts_with("http://") || url_only.starts_with("https://") {
            if link_hub {
                return format!("[{label}]({url_only})");
            }
            if is_bulky_action_url(url_only) {
                return label.to_string();
            }
            if let Some(base) = base_url {
                if let Ok(u) = Url::parse(url_only) {
                    if hosts_same_site(&u, base) {
                        return label.to_string();
                    }
                }
            }
            format!("[{label}]({url_only})")
        } else if link_hub && !url_only.is_empty() && !url_only.starts_with('#') {
            format!("[{label}]({url_only})")
        } else {
            label.to_string()
        }
    })
}

fn extract_section_md(md: &str, query: &str) -> Option<String> {
    let q_low = query.to_ascii_lowercase();
    let chunks = digest::parse_chunks(md, DocKind::Markdown);
    let idx = chunks.iter().position(|c| {
        !c.heading.is_empty()
            && c.level > 0
            && c.heading.to_ascii_lowercase().contains(&q_low)
    })?;
    let start_level = chunks[idx].level;
    let byte_start = chunks[idx].byte_start;
    let mut byte_end = md.len();
    for next in chunks.iter().skip(idx + 1) {
        if next.level > 0 && next.level <= start_level {
            byte_end = next.byte_start;
            break;
        }
    }
    Some(md[byte_start..byte_end].trim_end().to_string())
}

fn format_fetched_body_checked(
    mut md: String,
    opts: &FetchOptions,
    is_markdown: bool,
    final_url: &str,
    link_hub: bool,
    allow_long_url: bool,
) -> Result<String, (i32, String)> {
    let base_parsed = Url::parse(final_url).ok();
    if is_markdown && !opts.raw {
        md = strip_doc_links_for_display(&md, base_parsed.as_ref(), link_hub, opts.keep_links);
    }
    let mut section_line_offset = 0usize;
    if let Some(ref sec) = opts.section {
        if is_markdown {
            if let Some(extracted) = extract_section_md(&md, sec) {
                let before_bytes = md.find(&extracted).unwrap_or(0);
                section_line_offset = md[..before_bytes].lines().count();
                md = extracted;
            } else {
                return Err((1, format!("fetch: section '{sec}' not found")));
            }
        } else {
            return Err((1, "fetch: --section requires Markdown/HTML content (got non-Markdown)".to_string()));
        }
    }
    if let Some(ref q) = opts.query {
        let jump = JumpHint::Web {
            url: opts.url.clone(),
            compact_only: !allow_long_url,
        };
        let budget = match opts.max_chars {
            Some(n) if n > 0 => n,
            _ => 12_000,
        };
        md = digest::extract_query_chunks(
            &md,
            q,
            budget,
            if is_markdown { Some("md") } else { None },
            section_line_offset,
            &jump,
        );
    }
    if let Some(ref pat) = opts.find {
        md = digest::extract_find_with_breadcrumbs(&md, pat, section_line_offset)?;
    }
    if let Some((start_l, end_l)) = opts.lines {
        if start_l > 0 && end_l >= start_l {
            let all_lines: Vec<&str> = md.lines().collect();
            let total_lines = all_lines.len();
            let s_idx = start_l.saturating_sub(1);
            if s_idx >= total_lines {
                md = format!("[lines {start_l}-{end_l} out of range (document has {total_lines} lines)]");
            } else {
                let e_idx = end_l.min(total_lines);
                let mut sliced = all_lines[s_idx..e_idx].join("\n");
                if start_l > 1 || e_idx < total_lines {
                    sliced.push_str(&format!(
                        "\n\n[showing lines {start_l}-{e_idx} of {total_lines} — omit --lines for all]"
                    ));
                }
                md = sliced;
            }
        }
    }
    if opts.query.is_none() {
        Ok(apply_max_chars(md, opts.max_chars.unwrap_or(0)))
    } else {
        Ok(md)
    }
}

#[cfg(test)]
pub fn format_fetched_body(md: String, opts: &FetchOptions) -> String {
    match format_fetched_body_checked(md, opts, !opts.raw, &opts.url, false, true) {
        Ok(s) => s,
        Err((_, msg)) => format!("[{msg}]"),
    }
}

pub fn apply_max_chars(text: String, max_chars: usize) -> String {
    if max_chars == 0 {
        return text;
    }
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return text;
    }
    let cut_byte = text
        .char_indices()
        .nth(max_chars)
        .map(|(idx, _)| idx)
        .unwrap_or(text.len());
    let search_start = output::ceil_char_boundary(&text, cut_byte.saturating_sub(200)).min(cut_byte);
    let snap = text[search_start..cut_byte]
        .rfind('\n')
        .map(|rel| search_start + rel)
        .unwrap_or(cut_byte);
    let shown_chars = text[..snap].chars().count();
    let head_raw = text[..snap].trim_end();
    let head_safe = output::fit_utf8_fence_safe(head_raw, usize::MAX, output::CutMode::Head);
    format!(
        "{head_safe}\n\n[truncated at {shown_chars} / {total_chars} chars — pass --max-chars 0 for full output]"
    )
}

fn ensure_trailing_newline(mut s: String) -> String {
    if !s.is_empty() && !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

pub fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

// ============================================================================
// Provider-agnostic `websearch` + parallel `--fetch N`
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchProvider {
    Brave(String),
    Tavily(String),
    Exa(String),
    Searxng(String),
    /// Keenable: `Some(key)` is the keyed `/v1/search`; `None` is the keyless
    /// `/v1/search/public`, which is only selected when the user explicitly opts in
    /// with `KEENABLE_KEYLESS=1` (it is never a fallback).
    Keenable(Option<String>),
}

impl SearchProvider {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Brave(_) => "brave",
            Self::Tavily(_) => "tavily",
            Self::Exa(_) => "exa",
            Self::Searxng(_) => "searxng",
            Self::Keenable(_) => "keenable",
        }
    }
}

const SEARCH_PROVIDER_VARS_HINT: &str =
    "BRAVE_API_KEY, TAVILY_API_KEY, EXA_API_KEY, SEARXNG_URL, or KEENABLE_API_KEY";

pub fn detect_search_provider_with_env(env: &HashMap<OsString, OsString>) -> Option<SearchProvider> {
    pick_search_provider(&|var| search_env_value(env, var))
}

/// Selects the search provider in precedence order using `lookup` (keyed providers first,
/// explicit keyless Keenable opt-in last).
fn pick_search_provider(lookup: &dyn Fn(&str) -> Option<String>) -> Option<SearchProvider> {
    for (var, ctor) in [
        ("BRAVE_API_KEY", SearchProvider::Brave as fn(String) -> SearchProvider),
        ("TAVILY_API_KEY", SearchProvider::Tavily as fn(String) -> SearchProvider),
        ("EXA_API_KEY", SearchProvider::Exa as fn(String) -> SearchProvider),
        ("SEARXNG_URL", SearchProvider::Searxng as fn(String) -> SearchProvider),
        (
            "KEENABLE_API_KEY",
            (|key| SearchProvider::Keenable(Some(key))) as fn(String) -> SearchProvider,
        ),
    ] {
        if let Some(val) = lookup(var) {
            return Some(ctor(val));
        }
    }
    match lookup("KEENABLE_KEYLESS") {
        Some(flag) if flag == "1" || flag.eq_ignore_ascii_case("true") => {
            Some(SearchProvider::Keenable(None))
        }
        _ => None,
    }
}

/// Returns a trimmed, non-empty variable value from `env` first (shadowing process env), then `std::env`.
fn search_env_value(env: &HashMap<OsString, OsString>, var: &str) -> Option<String> {
    let from_shell = env
        .iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(var))
        .map(|(_, v)| v.to_string_lossy().into_owned());
    let val = from_shell.or_else(|| std::env::var(var).ok())?;
    let trimmed = val.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub fn detect_search_provider() -> Option<SearchProvider> {
    detect_search_provider_with_env(&HashMap::new())
}

pub fn search_provider_status() -> String {
    match detect_search_provider() {
        Some(p) => format!("ready ({})", p.name()),
        None => format!("none configured (set {SEARCH_PROVIDER_VARS_HINT})"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

#[derive(Debug, Clone)]
pub struct SearchOptions {
    pub query: String,
    pub limit: usize,
    pub fetch_count: usize,
    pub max_chars: Option<usize>,
    pub fresh: bool,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SearchOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub web_tag: String,
    pub original_bytes: usize,
    pub fetched_pages: usize,
    pub cached_hits: usize,
}

#[allow(dead_code)]
pub async fn run_websearch(opts: SearchOptions) -> SearchOutcome {
    run_websearch_with_env(opts, &HashMap::new()).await
}

pub(crate) fn websearch_per_page_budget(n_fetch: usize, override_max_chars: Option<usize>) -> usize {
    override_max_chars.unwrap_or_else(|| (12_000 / n_fetch.max(1)).clamp(800, 4_000))
}

pub async fn run_websearch_with_env(
    opts: SearchOptions,
    env: &HashMap<OsString, OsString>,
) -> SearchOutcome {
    let Some(provider) = detect_search_provider_with_env(env) else {
        return SearchOutcome {
            stdout: String::new(),
            stderr: format!("websearch: no search provider configured — set {SEARCH_PROVIDER_VARS_HINT}\n"),
            exit_code: 1,
            web_tag: "web · unconfigured".to_string(),
            original_bytes: 0,
            fetched_pages: 0,
            cached_hits: 0,
        };
    };

    let rt = match web_runtime() {
        Ok(r) => r,
        Err(e) => {
            return SearchOutcome {
                stdout: String::new(),
                stderr: format!("websearch: {e}\n"),
                exit_code: 1,
                web_tag: "web · error".to_string(),
                original_bytes: 0,
                fetched_pages: 0,
                cached_hits: 0,
            };
        }
    };

    let limit = opts.limit.clamp(1, 20);
    let timeout = Duration::from_millis(opts.timeout_ms.unwrap_or(DEFAULT_TOTAL_TIMEOUT_MS).max(200));

    let hits = match query_provider(rt, &provider, &opts.query, limit, timeout).await {
        Ok(h) => h,
        Err(e) => {
            return SearchOutcome {
                stdout: String::new(),
                stderr: format!("websearch ({}): {e}\n", provider.name()),
                exit_code: 1,
                web_tag: format!("web · {} error", provider.name()),
                original_bytes: 0,
                fetched_pages: 0,
                cached_hits: 0,
            };
        }
    };

    if hits.is_empty() {
        return SearchOutcome {
            stdout: format!("No results for '{}'\n", opts.query),
            stderr: String::new(),
            exit_code: 0,
            web_tag: format!("web · {} · 0 results", provider.name()),
            original_bytes: 0,
            fetched_pages: 0,
            cached_hits: 0,
        };
    }

    if opts.fetch_count == 0 {
        let mut out = String::new();
        for (idx, hit) in hits.iter().enumerate() {
            let title = collapse_whitespace_single_line(&hit.title);
            let snip = collapse_whitespace_single_line(&hit.snippet);
            out.push_str(&format!("{}. {} | {} | {}\n", idx + 1, title, hit.url, snip));
        }
        return SearchOutcome {
            stdout: out,
            stderr: String::new(),
            exit_code: 0,
            web_tag: format!("web · {} · {} results", provider.name(), hits.len()),
            original_bytes: 0,
            fetched_pages: 0,
            cached_hits: 0,
        };
    }

    let n_fetch = opts.fetch_count.min(hits.len()).min(12);
    let per_page_budget = websearch_per_page_budget(n_fetch, opts.max_chars);
    let futs = hits.iter().take(n_fetch).map(|hit| {
        fetch_url_internal(
            FetchOptions {
                url: hit.url.clone(),
                raw: false,
                fresh: opts.fresh,
                keep_links: false,
                max_chars: Some(per_page_budget),
                lines: None,
                find: None,
                section: None,
                query: Some(opts.query.clone()),
                timeout_ms: opts.timeout_ms,
                out_file: None,
            },
            false,
            false,
            None,
        )
    });
    let fetched = join_all(futs).await;

    let mut ok_count = 0usize;
    let mut cached_hits = 0usize;
    let mut total_original_bytes = 0usize;
    let mut out = String::new();
    for (idx, (hit, res)) in hits.iter().take(n_fetch).zip(fetched).enumerate() {
        if idx > 0 {
            out.push_str("\n---\n\n");
        }
        let title = collapse_whitespace_single_line(&hit.title);
        out.push_str(&format!("## [{}] {}\n", idx + 1, title));
        out.push_str(&format!("URL: {}\n", hit.url));
        out.push_str(&format!("Source: [{}ms · {}]\n\n", res.elapsed_ms, res.web_tag));
        total_original_bytes += res.original_bytes;
        if res.from_cache {
            cached_hits += 1;
        }
        if res.exit_code == 0 {
            ok_count += 1;
            out.push_str(res.stdout.trim_end());
            out.push('\n');
        } else if !res.stdout.trim().is_empty() {
            out.push_str(res.stdout.trim());
            out.push('\n');
        } else if !res.stderr.trim().is_empty() {
            out.push_str(&format!("[skipped: {}]\n", res.stderr.trim()));
        } else {
            out.push_str(&format!("[skipped: exit {}]\n", res.exit_code));
        }
    }

    SearchOutcome {
        stdout: out,
        stderr: if ok_count == 0 {
            format!("websearch: all {n_fetch} page fetches failed or were blocked\n")
        } else {
            String::new()
        },
        exit_code: if ok_count == 0 { 1 } else { 0 },
        web_tag: format!(
            "web · {} · fetched {ok_count}/{n_fetch} pages",
            provider.name()
        ),
        original_bytes: total_original_bytes,
        fetched_pages: ok_count,
        cached_hits,
    }
}

async fn query_provider(
    rt: &WebRuntime,
    provider: &SearchProvider,
    query: &str,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<SearchHit>, String> {
    let resp = match provider {
        SearchProvider::Brave(key) => rt
            .strict_client
            .get("https://api.search.brave.com/res/v1/web/search")
            .query(&[("q", query), ("count", &limit.to_string())])
            .header("X-Subscription-Token", key)
            .header(ACCEPT, "application/json")
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| e.to_string())?,
        SearchProvider::Tavily(key) => rt
            .strict_client
            .post("https://api.tavily.com/search")
            .json(&serde_json::json!({
                "api_key": key,
                "query": query,
                "max_results": limit,
                "search_depth": "basic"
            }))
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| e.to_string())?,
        SearchProvider::Exa(key) => rt
            .strict_client
            .post("https://api.exa.ai/search")
            .header("x-api-key", key)
            .json(&serde_json::json!({
                "query": query,
                "numResults": limit,
                "contents": { "highlights": { "numSentences": 2 } }
            }))
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| e.to_string())?,
        SearchProvider::Searxng(base) => {
            let url = format!("{}/search", base.trim_end_matches('/'));
            rt.provider_client
                .get(url)
                .query(&[("q", query), ("format", "json")])
                .header(ACCEPT, "application/json")
                .timeout(timeout)
                .send()
                .await
                .map_err(|e| e.to_string())?
        }
        SearchProvider::Keenable(key) => {
            let body = serde_json::json!({ "query": query, "max_results": limit });
            let req = match key {
                Some(key) => rt
                    .strict_client
                    .post("https://api.keenable.ai/v1/search")
                    .header("X-API-Key", key),
                // Keyless endpoint requires client identification via `X-Keenable-Title`.
                None => rt
                    .strict_client
                    .post("https://api.keenable.ai/v1/search/public")
                    .header("X-Keenable-Title", "fastsh"),
            };
            req.header(ACCEPT, "application/json")
                .json(&body)
                .timeout(timeout)
                .send()
                .await
                .map_err(|e| e.to_string())?
        }
    };

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let mut resp = resp;
    let mut raw_json = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("read error: {e}"))? {
        if raw_json.len() + chunk.len() > MAX_TEXT_BODY_BYTES {
            return Err("search provider response exceeded 2MB cap".to_string());
        }
        raw_json.extend_from_slice(&chunk);
    }
    let val: Value = serde_json::from_slice(&raw_json).map_err(|e| format!("invalid JSON: {e}"))?;
    Ok(parse_provider_results(provider, &val, limit))
}

pub fn parse_provider_results(provider: &SearchProvider, val: &Value, limit: usize) -> Vec<SearchHit> {
    let arr = match provider {
        SearchProvider::Brave(_) => val
            .get("web")
            .and_then(|w| w.get("results"))
            .and_then(|r| r.as_array()),
        SearchProvider::Tavily(_)
        | SearchProvider::Exa(_)
        | SearchProvider::Searxng(_)
        | SearchProvider::Keenable(_) => val.get("results").and_then(|r| r.as_array()),
    };
    let Some(items) = arr else {
        return Vec::new();
    };
    let mut seen_urls = HashSet::new();
    items
        .iter()
        .filter_map(|item| {
            let url = item.get("url")?.as_str()?.trim().to_string();
            if url.is_empty() || !seen_urls.insert(url.clone()) {
                return None;
            }
            let title = item
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or(&url)
                .to_string();
            let snippet = match provider {
                SearchProvider::Brave(_) => item
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                SearchProvider::Tavily(_) | SearchProvider::Searxng(_) => item
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                SearchProvider::Keenable(_) => item
                    .get("snippet")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                SearchProvider::Exa(_) => item
                    .get("highlights")
                    .and_then(|v| v.as_array())
                    .map(|hs| {
                        hs.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .or_else(|| {
                        item.get("text")
                            .and_then(|v| v.as_str())
                            .map(|s| s.chars().take(240).collect())
                    })
                    .unwrap_or_default(),
            };
            Some(SearchHit {
                title,
                url,
                snippet,
            })
        })
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distill_html_extracts_main_and_strips_chrome() {
        let html = r#"
        <!doctype html>
        <html>
          <head><title>Rust OnceLock Docs</title><style>.x{color:red}</style></head>
          <body>
            <nav><a href="/">Home</a><a href="/docs">Docs</a></nav>
            <main>
              <h1>OnceLock</h1>
              <p>A synchronization primitive which can be written to only once.</p>
              <p>More details here so it clears the minimum main content length cleanly.</p>
            </main>
            <footer>Copyright 2026</footer>
            <script>console.log("noise")</script>
          </body>
        </html>
        "#;
        let md = distill_html(html).unwrap();
        assert!(md.starts_with("# OnceLock"));
        assert!(md.contains("synchronization primitive"));
        assert!(!md.contains("Home"));
        assert!(!md.contains("Copyright 2026"));
        assert!(!md.contains("console.log"));
        assert!(!md.contains("color:red"));

        let no_h1 = r#"<html><head><title>Title Fallback</title></head><body><main><p>Body paragraph with enough characters to clear the 80 char threshold cleanly.</p></main></body></html>"#;
        let md2 = distill_html(no_h1).unwrap();
        assert!(md2.starts_with("# Title Fallback"));
    }

    #[test]
    fn block_classifier_catches_403_and_js_challenge() {
        assert!(looks_like_js_or_bot_wall(StatusCode::FORBIDDEN, "denied", "denied"));
        assert!(looks_like_js_or_bot_wall(
            StatusCode::OK,
            "<html><body>Just a moment... Checking your browser</body></html>",
            "Just a moment... Checking your browser"
        ));
        assert!(!looks_like_js_or_bot_wall(
            StatusCode::OK,
            "<html><body><p>Normal short page</p></body></html>",
            &"a".repeat(300)
        ));
    }

    #[test]
    fn max_chars_truncates_cleanly_with_notice() {
        let s = "line one\nline two\nline three\nline four".to_string();
        let cut = apply_max_chars(s, 18);
        assert!(cut.starts_with("line one\nline two"));
        assert!(cut.contains("truncated at"));
        assert!(cut.contains("--max-chars 0"));
    }

    #[test]
    fn strip_links_and_targeted_filters_work() {
        let sample = "# Arc\n\nUses [Mutex](struct.Mutex.html \"struct std::sync::Mutex\") and [Rust](https://www.rust-lang.org \"home\").\n\n## Examples\nLine A\nget_or_init here\nLine B\n\n## Footer\nEnd";
        let opts = FetchOptions {
            url: "https://x.test".into(),
            raw: false,
            fresh: false,
            keep_links: false,
            max_chars: Some(24_000),
            lines: None,
            find: None,
            section: Some("Examples".into()),
            query: None,
            timeout_ms: None,
            out_file: None,
        };
        let stripped = strip_relative_doc_links(sample);
        assert!(stripped.contains("Uses Mutex and [Rust](https://www.rust-lang.org)."));
        let sec = format_fetched_body(sample.into(), &opts);
        assert!(sec.contains("## Examples"));
        assert!(sec.contains("get_or_init"));
        assert!(!sec.contains("## Footer"));

        let mut fopts = opts.clone();
        fopts.section = None;
        fopts.find = Some("get_or_init".into());
        let found = format_fetched_body(sample.into(), &fopts);
        assert!(found.contains("get_or_init"));
        assert!(!found.contains("Mutex"));
    }

    #[test]
    fn parses_all_four_search_providers() {
        let brave = serde_json::json!({
            "web": { "results": [{"title": "B1", "url": "https://b.test", "description": "desc b"}] }
        });
        assert_eq!(
            parse_provider_results(&SearchProvider::Brave("k".into()), &brave, 5),
            vec![SearchHit { title: "B1".into(), url: "https://b.test".into(), snippet: "desc b".into() }]
        );

        let tavily = serde_json::json!({
            "results": [{"title": "T1", "url": "https://t.test", "content": "desc t"}]
        });
        assert_eq!(
            parse_provider_results(&SearchProvider::Tavily("k".into()), &tavily, 5),
            vec![SearchHit { title: "T1".into(), url: "https://t.test".into(), snippet: "desc t".into() }]
        );

        let exa = serde_json::json!({
            "results": [{"title": "E1", "url": "https://e.test", "highlights": ["hl1", "hl2"]}]
        });
        assert_eq!(
            parse_provider_results(&SearchProvider::Exa("k".into()), &exa, 5),
            vec![SearchHit { title: "E1".into(), url: "https://e.test".into(), snippet: "hl1 hl2".into() }]
        );

        let searx = serde_json::json!({
            "results": [{"title": "S1", "url": "https://s.test", "content": "desc s"}]
        });
        assert_eq!(
            parse_provider_results(&SearchProvider::Searxng("http://x".into()), &searx, 5),
            vec![SearchHit { title: "S1".into(), url: "https://s.test".into(), snippet: "desc s".into() }]
        );
    }

    #[test]
    fn parses_keenable_results_and_respects_limit() {
        let keenable = serde_json::json!({
            "query": "q",
            "mode": "pro",
            "results": [
                {"title": "K1", "url": "https://k.test", "snippet": "desc k", "published_at": "2026-10-30T00:00:00Z"},
                {"title": "dup", "url": "https://k.test", "snippet": "again"},
                {"url": "https://k2.test"},
                {"title": "K3", "url": "https://k3.test", "snippet": "third"}
            ]
        });
        let want = vec![
            SearchHit { title: "K1".into(), url: "https://k.test".into(), snippet: "desc k".into() },
            SearchHit { title: "https://k2.test".into(), url: "https://k2.test".into(), snippet: "".into() },
        ];
        for provider in [SearchProvider::Keenable(Some("k".into())), SearchProvider::Keenable(None)] {
            assert_eq!(parse_provider_results(&provider, &keenable, 2), want);
        }
        assert_eq!(SearchProvider::Keenable(None).name(), "keenable");
    }

    fn pick(vars: &[(&str, &str)]) -> Option<SearchProvider> {
        pick_search_provider(&|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
    }

    #[test]
    fn keenable_is_last_and_keyless_is_opt_in_only() {
        for (var, want) in [
            ("BRAVE_API_KEY", "brave"),
            ("TAVILY_API_KEY", "tavily"),
            ("EXA_API_KEY", "exa"),
            ("SEARXNG_URL", "searxng"),
        ] {
            let got = pick(&[("KEENABLE_API_KEY", "kk"), ("KEENABLE_KEYLESS", "1"), (var, "x")]);
            assert_eq!(got.map(|p| p.name()), Some(want), "{var} must win");
        }
        assert_eq!(
            pick(&[("KEENABLE_API_KEY", "  kk  ")]),
            Some(SearchProvider::Keenable(Some("kk".into())))
        );
        assert_eq!(pick(&[("KEENABLE_API_KEY", "   ")]), None);
        assert_eq!(pick(&[]), None);
        assert_eq!(pick(&[("KEENABLE_KEYLESS", "0")]), None);
        assert_eq!(pick(&[("KEENABLE_KEYLESS", "yes")]), None);
        assert_eq!(pick(&[("KEENABLE_KEYLESS", "1")]), Some(SearchProvider::Keenable(None)));
        assert_eq!(pick(&[("KEENABLE_KEYLESS", "TRUE")]), Some(SearchProvider::Keenable(None)));
        assert_eq!(
            pick(&[("KEENABLE_KEYLESS", "1"), ("KEENABLE_API_KEY", "kk")]),
            Some(SearchProvider::Keenable(Some("kk".into())))
        );

        let mut env = HashMap::new();
        env.insert(OsString::from("keenable_keyless"), OsString::from("1"));
        assert_eq!(
            detect_search_provider_with_env(&env),
            Some(SearchProvider::Keenable(None))
        );
        env.insert(OsString::from("EXA_API_KEY"), OsString::from("exa-k"));
        assert_eq!(
            detect_search_provider_with_env(&env),
            Some(SearchProvider::Exa("exa-k".into()))
        );
    }

    #[test]
    fn max_chars_and_markdown_filters_respect_utf8_and_code_fences() {
        let multi = "αβγδεζηθικ\n".repeat(4);
        let capped = apply_max_chars(multi, 10);
        assert!(capped.is_char_boundary(capped.len()));
        assert!(capped.contains("truncated at"));

        let md = "# Title\n\n```md\n# FakeHeading\n[keep](local.html)\n```\n\nInline `[stay](here.md)` and [drop](rel.md \"tip\").\n\n## Real Section\nBody line\n";
        let stripped = strip_relative_doc_links(md);
        assert!(stripped.contains("[keep](local.html)"));
        assert!(stripped.contains("`[stay](here.md)`"));
        assert!(stripped.contains("and drop."));

        let sec = extract_section_md(md, "Real Section").unwrap();
        assert!(sec.contains("Body line"));
        assert!(extract_section_md(md, "FakeHeading").is_none());
    }

    #[tokio::test]
    async fn ssrf_guard_blocks_private_targets_on_redirect_and_allows_direct_loopback() {
        assert!(validate_url_ssrf("http://127.0.0.1:8080/health", true).await.is_ok());
        assert!(validate_url_ssrf("http://127.0.0.1:8080/health", false).await.is_err());
        assert!(validate_url_ssrf("http://169.254.169.254/latest/meta-data/", false).await.is_err());
        assert!(validate_url_ssrf("http://10.0.0.1/", false).await.is_err());
        assert!(validate_url_ssrf("http://localhost:3000/", false).await.is_err());
        assert!(validate_url_ssrf("http://[::1]:8080/", false).await.is_err());
    }

    #[test]
    fn link_hubs_and_line_invariant_preserve_links_and_newlines() {
        let llms_txt = "# Docs Hub\n\n- [Guide](guides/intro.md \"Intro\")\n- [CLI](cli.md)\n- [SDK](sdk.md)\n";
        assert!(is_link_hub("https://docs.example.test/llms.txt", llms_txt));
        let base = Url::parse("https://docs.example.test/llms.txt").unwrap();
        let canonical = canonicalize_md_links(llms_txt, &base);
        let display_hub = strip_doc_links_for_display(&canonical, Some(&base), true, false);
        assert!(display_hub.contains("https://docs.example.test/guides/intro.md"));
        assert_eq!(canonical.lines().count(), display_hub.lines().count());
        assert_eq!(
            canonical.bytes().filter(|&b| b == b'\n').count(),
            display_hub.bytes().filter(|&b| b == b'\n').count()
        );

        let normal = "# Spec\n\nUses [Foo\nBar](rel.md \"tip\").\nNext line.\n";
        let normal_canon = canonicalize_md_links(normal, &base);
        let normal_disp = strip_doc_links_for_display(&normal_canon, Some(&base), false, false);
        let rel_stripped = strip_relative_doc_links(normal);
        assert_eq!(
            normal.bytes().filter(|&b| b == b'\n').count(),
            normal_canon.bytes().filter(|&b| b == b'\n').count()
        );
        assert_eq!(
            normal_canon.bytes().filter(|&b| b == b'\n').count(),
            normal_disp.bytes().filter(|&b| b == b'\n').count()
        );
        assert_eq!(
            normal.bytes().filter(|&b| b == b'\n').count(),
            rel_stripped.bytes().filter(|&b| b == b'\n').count()
        );
    }

    #[test]
    fn multi_article_thread_preserves_all_comments_and_closing_fix() {
        let mut html = String::from("<html><head><title>Issue Thread #42</title></head><body><div id=\"comments\">");
        for i in 1..=40 {
            if i == 20 {
                html.push_str("<article><p>Comment 20 code reproducer:</p><pre><code>fn repro() { panic!(\"boom\"); }</code></pre></article>");
            } else if i == 40 {
                html.push_str("<article><p>Comment 40 FIX: upgrade crate v2.3.1 resolves the hang completely.</p></article>");
            } else {
                html.push_str(&format!("<article><p>Comment {i}: verifying behavior across workers with enough words to exceed 80 chars comfortably.</p></article>"));
            }
        }
        html.push_str("</div></body></html>");
        let dist = distill_html_rich(&html).unwrap();
        assert!(dist.md.contains("Comment 1:"));
        assert!(dist.md.contains("Comment 20"));
        assert!(dist.md.contains("Comment 40 FIX"));

        let digested = digest::smart_digest(&dist.md, 1_600, Some("md"), 0, &JumpHint::None);
        assert!(digested.len() <= 1_600);
        assert!(digested.contains("Comment 1:"));
        assert!(digested.contains("repro()"));
        assert!(digested.contains("Comment 40 FIX"));
    }

    #[test]
    fn spa_json_ld_and_meta_extract_article_without_chrome() {
        let html = r#"<!doctype html>
        <html>
          <head>
            <title>SPA News</title>
            <meta name="description" content="Fallback summary from meta tag." />
            <script type="application/ld+json">
              {"@context":"https://schema.org","headline":"JSON-LD Story Headline","articleBody":"Complete story body stored in structured LD JSON so client-rendered SPAs still surrender readable facts cleanly. Adding sufficient narrative detail across multiple sentences to exceed two hundred characters comfortably and represent real journalism metadata."}
            </script>
          </head>
          <body>
            <div hidden>Hidden banner</div>
            <div aria-hidden="true">Screenreader hidden junk</div>
            <div role="dialog">Accept all cookies now</div>
            <div id="__next"></div>
            <script>window.__DATA__={};</script>
          </body>
        </html>"#;
        let dist = distill_html_rich(html).unwrap();
        assert!(dist.used_json_ld);
        assert!(dist.md.contains("JSON-LD Story Headline"));
        assert!(dist.md.contains("Complete story body"));
        assert_eq!(dist.meta_desc, "Fallback summary from meta tag.");
        assert!(!dist.md.contains("Hidden banner"));
        assert!(!dist.md.contains("Accept all cookies"));
    }

    #[test]
    fn arxiv_pdf_hint_and_split_cache_roundtrip_work() {
        let u1 = Url::parse("https://arxiv.org/pdf/2401.12345.pdf").unwrap();
        let u2 = Url::parse("https://arxiv.org/pdf/2401.12345").unwrap();
        let u3 = Url::parse("https://example.com/file.pdf").unwrap();
        assert!(arxiv_pdf_hint(&u1, "application/pdf").contains("arxiv.org/html/2401.12345"));
        assert!(arxiv_pdf_hint(&u2, "application/pdf").contains("arxiv.org/html/2401.12345"));
        assert!(arxiv_pdf_hint(&u3, "application/pdf").is_empty());
        assert!(arxiv_pdf_hint(&u1, "text/html").is_empty());

        let tmp = std::env::temp_dir().join(format!("fastsh-web-split-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let rt = WebRuntime {
            strict_client: Client::new(),
            loopback_client: Client::new(),
            provider_client: Client::new(),
            cache_dir: tmp.clone(),
            mem_cache: Mutex::new(HashMap::new()),
        };
        let url = "https://split-cache.test/doc";
        let key = cache_key(url, false);
        let legacy = tmp.join(format!("{key}.cache"));
        fs::write(&legacy, b"legacy_junk").unwrap();
        let body_text = "# Doc\nLine 2\nLine 3\n";
        let body_path = write_cache(
            &rt,
            url,
            url,
            false,
            200,
            512,
            "md",
            Some("\"v1\"".into()),
            Some("420".into()),
            false,
            body_text,
        );
        assert!(body_path.ends_with(format!("{key}.txt")));
        assert!(tmp.join(format!("{key}.meta.json")).exists());
        assert!(!legacy.exists(), "legacy .cache must be cleaned up");
        assert_eq!(fs::read_to_string(&body_path).unwrap(), body_text);

        // Clear memory cache to prove disk split-cache read works
        rt.mem_cache.lock().unwrap().clear();
        match read_cache_status(&rt, url, false) {
            CacheLookup::Fresh(rec) => {
                assert_eq!(rec.body, body_text);
                assert_eq!(rec.x_markdown_tokens.as_deref(), Some("420"));
                assert_eq!(rec.cache_path, body_path);
            }
            _ => panic!("expected Fresh hit from split cache"),
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn websearch_per_page_budget_scales_with_fetch_count() {
        assert_eq!(websearch_per_page_budget(1, None), 4_000);
        assert_eq!(websearch_per_page_budget(3, None), 4_000);
        assert_eq!(websearch_per_page_budget(5, None), 2_400);
        assert_eq!(websearch_per_page_budget(20, None), 800);
        assert_eq!(websearch_per_page_budget(5, Some(1500)), 1_500);
    }

    #[test]
    fn rustdoc_not_link_hub_and_strips_backtick_links_while_cache_keeps_canonical() {
        let rustdoc = concat!(
            "# Struct [`String`](struct.String.html) [§](#top)\n\n",
            "See [`Vec`](../vec/struct.Vec.html) and [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110).\n\n",
            "## [Implementations](#implementations) [§](#implementations)\n\n",
            "### impl [`String`](struct.String.html)\n\n",
            "#### [`pub fn push_str`](struct.String.html#method.push_str) [§](#method.push_str)\n\n",
            "Appends [`&str`](../primitive.str.html) and [Run](https://play.rust-lang.org/?version=stable&code=%5D%0Afn+main%28%29+%7B%7D).\n\n",
            "Prose lines explaining UTF-8 allocation behavior without hub list styling.\n",
            "More narrative text so link_lines remains well below the hub threshold.\n",
        );
        let base_url = "https://doc.rust-lang.org/std/string/struct.String.html";
        let base = Url::parse(base_url).unwrap();
        assert!(!is_link_hub(base_url, rustdoc));

        let html_dir_list = (0..12)
            .map(|i| format!("- [Module Item {i}](mod_{i}/index.html)"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(is_link_hub("https://docs.example.test/api/", &html_dir_list));

        let canonical = canonicalize_md_links(rustdoc, &base);
        assert!(canonical.contains("[`Vec`](https://doc.rust-lang.org/std/vec/struct.Vec.html)"));
        assert!(canonical.contains("[`String`](https://doc.rust-lang.org/std/string/struct.String.html)"));

        let display = strip_doc_links_for_display(&canonical, Some(&base), false, false);
        assert!(display.contains("See `Vec` and [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110)."), "got:\n{display}");
        assert!(display.contains("### impl `String`"), "got:\n{display}");
        assert!(display.contains("Appends `&str` and Run."), "got:\n{display}");
        assert!(!display.contains("https://doc.rust-lang.org/"), "same-origin link not stripped:\n{display}");
        assert!(!display.contains("play.rust-lang.org"), "playground URL not stripped:\n{display}");
        assert!(!display.contains('§'), "bare anchor glyph not dropped:\n{display}");
        assert_eq!(
            canonical.bytes().filter(|&b| b == b'\n').count(),
            display.bytes().filter(|&b| b == b'\n').count()
        );

        let kept = strip_doc_links_for_display(&canonical, Some(&base), false, true);
        assert!(kept.contains("https://doc.rust-lang.org/std/vec/struct.Vec.html"));
        assert!(kept.contains("play.rust-lang.org"));
    }

    #[tokio::test]
    async fn out_bare_parent_304_with_location_and_binary_atomic_cleanup() {
        let bare_dir = std::env::temp_dir().join(format!("fastsh_web_bare_{}", std::process::id()));
        let _ = fs::remove_dir_all(&bare_dir);
        fs::create_dir_all(&bare_dir).unwrap();
        let mut bare_atomic = SafeAtomicFile::create(&bare_dir.join("bare_filename.md"), None, false).unwrap();
        bare_atomic.write_all(b"ok").unwrap();
        bare_atomic.commit().unwrap();
        let _ = fs::remove_dir_all(&bare_dir);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/doc304" {
                    let resp = format!(
                        "HTTP/1.1 304 Not Modified\r\nLocation: http://{}/wrong-redirect\r\nETag: \"v2\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        addr
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if path == "/binfail" {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 50000\r\nConnection: close\r\n\r\npartial_bytes")
                        .await;
                    // Drop socket before Content-Length completes to trigger stream error
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/markdown\r\nContent-Length: 16\r\nConnection: close\r\n\r\n# Redirect Wrong")
                        .await;
                }
            }
        });

        let rt = web_runtime().unwrap();
        let url_304 = format!("http://{addr}/doc304");
        let cached_txt = write_cache(
            rt,
            &url_304,
            &url_304,
            false,
            200,
            64,
            "md",
            Some("\"v1\"".into()),
            None,
            false,
            "# Cached Original Body\n",
        );
        // Backdate cached_at_secs to 1 so conditional If-None-Match triggers 304
        rt.mem_cache.lock().unwrap().clear();
        let meta_path = cached_txt.with_file_name(format!(
            "{}.meta.json",
            cached_txt.file_stem().unwrap().to_str().unwrap()
        ));
        let mut meta_v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
        meta_v["cached_at_secs"] = serde_json::json!(1u64);
        fs::write(&meta_path, serde_json::to_string(&meta_v).unwrap()).unwrap();

        let res_304 = fetch_url(FetchOptions {
            url: url_304.clone(),
            raw: false,
            fresh: false,
            keep_links: false,
            max_chars: None,
            lines: None,
            find: None,
            section: None,
            query: None,
            timeout_ms: Some(5_000),
            out_file: None,
        })
        .await;
        assert_eq!(res_304.exit_code, 0, "stderr: {}", res_304.stderr);
        assert!(
            res_304.stdout.contains("Cached Original Body"),
            "304 followed Location instead of serving cache: {}",
            res_304.stdout
        );

        let bin_dir = std::env::temp_dir().join(format!("fastsh_web_bin_{}", std::process::id()));
        let _ = fs::remove_dir_all(&bin_dir);
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_out = bin_dir.join("artifact.bin");
        let res_bin = fetch_url(FetchOptions {
            url: format!("http://{addr}/binfail"),
            raw: false,
            fresh: true,
            keep_links: false,
            max_chars: None,
            lines: None,
            find: None,
            section: None,
            query: None,
            timeout_ms: Some(5_000),
            out_file: Some(bin_out.clone()),
        })
        .await;
        assert_ne!(res_bin.exit_code, 0);
        assert!(!bin_out.exists(), "partial binary output must not be committed on error");
        let leftover: Vec<_> = fs::read_dir(&bin_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(leftover.is_empty(), "leftover temp files in {:?}", leftover);

        srv.abort();
        let _ = fs::remove_file(&cached_txt);
        let _ = fs::remove_file(&meta_path);
        let _ = fs::remove_dir_all(&bin_dir);
    }

    #[tokio::test]
    async fn ssrf_blocks_imds_reserved_cidrs_dns_failure_and_cross_origin_redirects() {
        let blocked_everywhere = [
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://0.0.0.0/",
            "http://0.10.20.30/",
            "http://240.0.0.1/",
            "http://192.0.0.1/",
            "http://[64:ff9b::1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[2002:a00:1::1]/",
            "http://[2001::1]/",
            "http://[fec0::1]/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://metadata.google.internal/",
        ];
        for url in blocked_everywhere {
            assert!(
                validate_url_ssrf(url, true).await.is_err(),
                "LoopbackOnly should block {url}"
            );
            assert!(
                validate_url_ssrf(url, false).await.is_err(),
                "Strict should block {url}"
            );
        }

        // Fail-closed on DNS resolution failure
        assert!(
            validate_url_ssrf("http://nonexistent-ssrf-test.invalid/", false)
                .await
                .is_err()
        );
        assert!(
            validate_url_ssrf("http://nonexistent-ssrf-test.invalid/", true)
                .await
                .is_err()
        );

        // Direct fetch_url to IMDS is blocked immediately
        let imds_res = fetch_url(FetchOptions {
            url: "http://169.254.169.254/latest/meta-data/".into(),
            raw: false,
            fresh: true,
            keep_links: false,
            max_chars: None,
            lines: None,
            find: None,
            section: None,
            query: None,
            timeout_ms: Some(1_000),
            out_file: None,
        })
        .await;
        assert_eq!(imds_res.exit_code, 2);
        assert!(
            imds_res.stderr.contains("blocked by SSRF guard"),
            "unexpected stderr: {}",
            imds_res.stderr
        );

        // Direct SsrfSafeResolver checks
        use reqwest::dns::Resolve;
        let strict_res = SsrfSafeResolver {
            policy: SsrfPolicy::Strict,
        };
        assert!(strict_res
            .resolve("localhost".parse().unwrap())
            .await
            .is_err());
        assert!(strict_res
            .resolve("nonexistent-ssrf-test.invalid".parse().unwrap())
            .await
            .is_err());
        let loop_res = SsrfSafeResolver {
            policy: SsrfPolicy::LoopbackOnly,
        };
        assert!(loop_res
            .resolve("metadata".parse().unwrap())
            .await
            .is_err());

        // Loopback server redirect tests: same-origin allowed, cross-origin IMDS/other-port blocked
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let other_port = addr.port().wrapping_add(1).max(1025);
        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp = if path == "/redir-imds" {
                    "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else if path == "/redir-other-port" {
                    format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other_port}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                } else if path == "/redir-same" {
                    "HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\nSAME_OK".to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mk_opts = |url: String| FetchOptions {
            url,
            raw: false,
            fresh: true,
            keep_links: false,
            max_chars: None,
            lines: None,
            find: None,
            section: None,
            query: None,
            timeout_ms: Some(3_000),
            out_file: None,
        };

        let r_imds = fetch_url(mk_opts(format!("http://{addr}/redir-imds"))).await;
        assert_eq!(r_imds.exit_code, 2, "IMDS redirect not blocked: {:?}", r_imds);
        assert!(r_imds.stderr.contains("blocked by SSRF guard"));

        let r_port = fetch_url(mk_opts(format!("http://{addr}/redir-other-port"))).await;
        assert_eq!(r_port.exit_code, 2, "cross-origin port redirect not blocked: {:?}", r_port);
        assert!(r_port.stderr.contains("blocked by SSRF guard"));

        let r_same = fetch_url(mk_opts(format!("http://{addr}/redir-same"))).await;
        assert_eq!(r_same.exit_code, 0, "same-origin redirect failed: {:?}", r_same);
        assert!(r_same.stdout.contains("SAME_OK"));

        srv.abort();
    }

    #[test]
    fn deep_dom_does_not_stack_overflow_and_link_scanner_is_linear() {
        let deep_html = format!(
            "<html><head><title>Deep</title></head><body><main>{}<p>Deep inner paragraph survives cleanly with enough words for distillation.</p>{}</main></body></html>",
            "<div>".repeat(5_000),
            "</div>".repeat(5_000)
        );
        let md = distill_html(&deep_html).expect("deep DOM should distill without stack overflow");
        assert!(md.contains("Deep inner paragraph survives cleanly"));

        let start = Instant::now();
        let base = Url::parse("https://docs.example.test/page").unwrap();
        let huge_line = format!("{}[link](rel.md)", "[".repeat(60_000));
        let canon = canonicalize_md_links(&huge_line, &base);
        assert!(canon.contains("https://docs.example.test/rel.md"));
        let disp = strip_doc_links_for_display(&canon, Some(&base), false, false);
        assert!(disp.ends_with("link"));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "link scanner took too long: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn out_file_rejects_directories_streams_raw_over_2mb_and_enforces_cap() {
        let base = std::env::temp_dir().join(format!("fastsh_web_out_p0_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root_dir = base.join("sandbox");
        let sub_dir = root_dir.join("existing_dir");
        fs::create_dir_all(&sub_dir).unwrap();

        let count_tmps = |dir: &Path| -> usize {
            fs::read_dir(dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
                .count()
        };

        // 1. Directory targets and root escapes rejected BEFORE temp file creation
        for bad in [
            PathBuf::from("."),
            sub_dir.clone(),
            PathBuf::from(format!("{}/", sub_dir.display())),
            root_dir.join("..").join("escape.txt"),
        ] {
            let res = fetch_url_with_root(
                FetchOptions {
                    url: "http://127.0.0.1:1/unused".into(),
                    raw: false,
                    fresh: true,
                    keep_links: false,
                    max_chars: None,
                    lines: None,
                    find: None,
                    section: None,
                    query: None,
                    timeout_ms: Some(1_000),
                    out_file: Some(bad.clone()),
                },
                Some(&root_dir),
            )
            .await;
            assert_ne!(res.exit_code, 0, "target {:?} must fail", bad);
        }
        assert_eq!(count_tmps(&root_dir), 0);
        assert_eq!(count_tmps(&sub_dir), 0);
        assert!(!base.join("escape.txt").exists());

        // 2. Local server with >2 MiB text/html and >50 MiB stream
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let big_html = format!(
            "<!doctype html><html><body><p>{}</p></body></html>",
            "A".repeat(2 * 1024 * 1024 + 512 * 1024)
        );
        let big_html_len = big_html.len();
        let big_html_arc = std::sync::Arc::new(big_html);
        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let html = big_html_arc.clone();
                tokio::spawn(async move {
                    let mut req_buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 1024];
                    while req_buf.len() < 8192 {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                req_buf.extend_from_slice(&tmp[..n]);
                                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&req_buf);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path == "/big-html" {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            html.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        for chunk in html.as_bytes().chunks(65_536) {
                            if sock.write_all(chunk).await.is_err() {
                                break;
                            }
                        }
                        let _ = sock.shutdown().await;
                    } else if path == "/too-large" {
                        let total = MAX_BINARY_SAVE_BYTES + 65_536;
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let chunk = vec![b'Z'; 65_536];
                        let mut sent = 0;
                        while sent < total {
                            let n = (total - sent).min(chunk.len());
                            if sock.write_all(&chunk[..n]).await.is_err() {
                                break;
                            }
                            sent += n;
                        }
                        let _ = sock.shutdown().await;
                    }
                });
            }
        });

        let html_out = root_dir.join("raw_page.html");
        let res_html = fetch_url_with_root(
            FetchOptions {
                url: format!("http://{addr}/big-html"),
                raw: false,
                fresh: true,
                keep_links: false,
                max_chars: None,
                lines: None,
                find: None,
                section: None,
                query: None,
                timeout_ms: Some(10_000),
                out_file: Some(html_out.clone()),
            },
            Some(&root_dir),
        )
        .await;
        assert_eq!(res_html.exit_code, 0, "stderr: {}", res_html.stderr);
        let saved = fs::read_to_string(&html_out).unwrap();
        assert_eq!(saved.len(), big_html_len, "raw -o must not truncate at 2 MiB");
        assert!(saved.starts_with("<!doctype html>"));
        assert!(!saved.contains("[stream capped at 2MB]"));

        let cap_out = root_dir.join("keep_existing.txt");
        fs::write(&cap_out, b"KEEP_ME_INTACT").unwrap();
        let res_cap = fetch_url_with_root(
            FetchOptions {
                url: format!("http://{addr}/too-large"),
                raw: false,
                fresh: true,
                keep_links: false,
                max_chars: None,
                lines: None,
                find: None,
                section: None,
                query: None,
                timeout_ms: Some(15_000),
                out_file: Some(cap_out.clone()),
            },
            Some(&root_dir),
        )
        .await;
        assert_ne!(res_cap.exit_code, 0, "exceeding save cap must fail non-zero");
        assert_eq!(
            fs::read(&cap_out).unwrap(),
            b"KEEP_ME_INTACT",
            "existing file must stay intact when -o exceeds cap"
        );
        assert_eq!(count_tmps(&root_dir), 0);

        srv.abort();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn apply_max_chars_closes_open_fences_and_lines_hint_is_consistent() {
        let md = "# Title\n\n```rust\nfn main() {\n    println!(\"hello world\");\n}\n```\n";
        let cut = apply_max_chars(md.to_string(), 34);
        assert!(cut.contains("truncated at"));
        let fence_lines = cut.lines().filter(|l| l.trim().starts_with("```")).count();
        assert_eq!(fence_lines % 2, 0, "unclosed fence in:\n{cut}");

        let opts = FetchOptions {
            url: "https://example.test/doc".into(),
            raw: false,
            fresh: false,
            keep_links: false,
            max_chars: None,
            lines: Some((1, 2)),
            find: None,
            section: None,
            query: None,
            timeout_ms: None,
            out_file: None,
        };
        let sliced = format_fetched_body("L1\nL2\nL3\nL4\n".into(), &opts);
        assert!(!sliced.contains("--lines 0"), "contradictory --lines 0 hint:\n{sliced}");
        assert!(sliced.contains("omit --lines"), "expected omit --lines hint:\n{sliced}");

        let utf8_fenced = "αβγδε\n```rust\nlet 变量 = \"测试\";\nlet more = 42;\n```\n";
        let char_cut = apply_max_chars(utf8_fenced.to_string(), 22);
        assert!(char_cut.contains("αβγδε"));
        assert!(char_cut.contains("truncated at"));
        let fences = char_cut
            .lines()
            .filter(|l| l.trim_start().starts_with("```"))
            .count();
        assert_eq!(fences % 2, 0, "unbalanced fence in utf8 char cut:\n{char_cut}");
    }

    #[test]
    fn web_cache_gc_evicts_expired_orphans_and_excess_bytes() {
        let dir = std::env::temp_dir().join(format!("fastsh_web_gc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mk_entry = |key: &str, body: &str, age_offset_secs: u64, base_now: u64| {
            let txt = dir.join(format!("{key}.txt"));
            let meta = dir.join(format!("{key}.meta.json"));
            fs::write(&txt, body).unwrap();
            fs::write(&meta, r#"{"url":"https://x.test"}"#).unwrap();
            let t = UNIX_EPOCH + Duration::from_secs(base_now.saturating_sub(age_offset_secs));
            fs::File::options().write(true).open(&txt).unwrap().set_modified(t).unwrap();
            fs::File::options().write(true).open(&meta).unwrap().set_modified(t).unwrap();
        };

        let now = 2_000_000_000u64;
        let expired_key = "00000000000000000000000000000001";
        let legacy_key = "00000000000000000000000000000002";
        let orphan_key = "00000000000000000000000000000003";
        let fresh_oldest = "00000000000000000000000000000004";
        let fresh_middle = "00000000000000000000000000000005";
        let fresh_newest = "00000000000000000000000000000006";

        // 1. Expired entry (age 400s > ttl 300s) -> evicted
        mk_entry(expired_key, "old body", 400, now);
        // 2. Legacy .cache and orphan .txt (age 120s > 60s) -> evicted
        let legacy = dir.join(format!("{legacy_key}.cache"));
        fs::write(&legacy, b"legacy").unwrap();
        let orphan = dir.join(format!("{orphan_key}.txt"));
        fs::write(&orphan, b"orphan").unwrap();
        let old_t = UNIX_EPOCH + Duration::from_secs(now - 120);
        fs::File::options().write(true).open(&orphan).unwrap().set_modified(old_t).unwrap();

        // 3. Three fresh entries (~112B each = 336B total); max_total_bytes = 230B evicts oldest fresh entry first
        mk_entry(fresh_oldest, &"A".repeat(90), 200, now);
        mk_entry(fresh_middle, &"B".repeat(90), 100, now);
        mk_entry(fresh_newest, &"C".repeat(90), 10, now);

        gc_web_cache_with_limits(&dir, now, 300, 230, Some(fresh_newest));

        assert!(!dir.join(format!("{expired_key}.txt")).exists());
        assert!(!dir.join(format!("{expired_key}.meta.json")).exists());
        assert!(!legacy.exists());
        assert!(!orphan.exists());
        assert!(!dir.join(format!("{fresh_oldest}.txt")).exists());
        assert!(!dir.join(format!("{fresh_oldest}.meta.json")).exists());
        assert!(dir.join(format!("{fresh_middle}.txt")).exists());
        assert!(dir.join(format!("{fresh_newest}.txt")).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn web_cache_gc_preserves_unrelated_txt_and_meta_json() {
        let dir = std::env::temp_dir().join(format!("fastsh_web_gc_unrelated_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let now = 2_000_000_000u64;
        let old_t = UNIX_EPOCH + Duration::from_secs(now - 7200);

        let notes = dir.join("notes.txt");
        let unrelated_meta = dir.join("unrelated.meta.json");
        let unrelated_cache = dir.join("my.cache");
        let unrelated_tmp = dir.join("notes.cache.tmp.123");
        fs::write(&notes, "important user notes".repeat(40)).unwrap();
        fs::write(&unrelated_meta, r#"{"unrelated":true}"#.repeat(20)).unwrap();
        fs::write(&unrelated_cache, b"keep-me").unwrap();
        fs::write(&unrelated_tmp, b"keep-tmp").unwrap();
        for p in [&notes, &unrelated_meta, &unrelated_cache, &unrelated_tmp] {
            fs::File::options().write(true).open(p).unwrap().set_modified(old_t).unwrap();
        }

        // Also include an actual stale cache temp file and a valid cache pair exceeding byte cap
        let stale_cache_tmp = dir.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.cache.tmp.999");
        fs::write(&stale_cache_tmp, b"stale").unwrap();
        fs::File::options()
            .write(true)
            .open(&stale_cache_tmp)
            .unwrap()
            .set_modified(old_t)
            .unwrap();

        let k1 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let k2 = "cccccccccccccccccccccccccccccccc";
        for (k, age) in [(k1, 50u64), (k2, 10u64)] {
            let txt = dir.join(format!("{k}.txt"));
            let meta = dir.join(format!("{k}.meta.json"));
            fs::write(&txt, "X".repeat(100)).unwrap();
            fs::write(&meta, r#"{"url":"https://x.test"}"#).unwrap();
            let t = UNIX_EPOCH + Duration::from_secs(now - age);
            fs::File::options().write(true).open(&txt).unwrap().set_modified(t).unwrap();
            fs::File::options().write(true).open(&meta).unwrap().set_modified(t).unwrap();
        }

        // Run GC with tiny max_total_bytes=130 so byte-limit pass evicts k1 while preserving unrelated files
        gc_web_cache_with_limits(&dir, now, 300, 130, Some(k2));

        assert!(notes.exists(), "unrelated notes.txt must survive orphan & byte-limit GC");
        assert!(unrelated_meta.exists(), "unrelated.meta.json must survive orphan & byte-limit GC");
        assert!(unrelated_cache.exists(), "unrelated .cache file must survive GC");
        assert!(unrelated_tmp.exists(), "unrelated .tmp. file must survive GC");
        assert!(!stale_cache_tmp.exists(), "stale 32-hex cache.tmp file should be removed");
        assert!(!dir.join(format!("{k1}.txt")).exists(), "oldest valid cache entry should be evicted by byte limit");
        assert!(dir.join(format!("{k2}.txt")).exists(), "skipped newest valid cache entry should remain");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn preserves_401_403_429_500_json_api_error_bodies_without_bot_wall_misclassification() {
        assert!(!looks_like_js_or_bot_wall(
            StatusCode::FORBIDDEN,
            r#"{"error":"access denied","captcha_required":false}"#,
            r#"{"error":"access denied"}"#
        ));
        assert!(looks_like_js_or_bot_wall(
            StatusCode::FORBIDDEN,
            "<html><body>Access denied</body></html>",
            "Access denied"
        ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp = match path {
                    "/api/401" => {
                        let body = r#"{"error":"unauthorized","message":"invalid token"}"#;
                        format!("HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                    "/api/403" => {
                        let body = r#"{"error":"access denied","scope":"repo:write"}"#;
                        format!("HTTP/1.1 403 Forbidden\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                    "/api/429" => {
                        let body = r#"{"error":"rate_limit_exceeded","retry_after":42}"#;
                        format!("HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                    "/api/500" => {
                        let body = r#"{"error":"internal_error","request_id":"req_99"}"#;
                        format!("HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                    "/api/bom403" => {
                        let body = "\u{FEFF}{\"error\":\"forbidden\",\"captcha\":\"bom_test\"}";
                        format!("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                    "/api/bom403-text" => {
                        let body = "\u{FEFF}{\"error\":\"forbidden\",\"captcha\":\"bom_test\"}";
                        format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                    _ => {
                        let body = "<html><body>Just a moment... Checking your browser</body></html>";
                        format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mk_opts = |path: &str| FetchOptions {
            url: format!("http://{addr}{path}"),
            raw: false,
            fresh: true,
            keep_links: false,
            max_chars: None,
            lines: None,
            find: None,
            section: None,
            query: None,
            timeout_ms: Some(3_000),
            out_file: None,
        };

        for (path, code_str, expected_fragment) in [
            ("/api/401", "401", "invalid token"),
            ("/api/403", "403", "repo:write"),
            ("/api/429", "429", "rate_limit_exceeded"),
            ("/api/500", "500", "req_99"),
            ("/api/bom403", "403", "bom_test"),
            ("/api/bom403-text", "403", "bom_test"),
        ] {
            let res = fetch_url(mk_opts(path)).await;
            assert_eq!(res.exit_code, 1, "{path} should exit 1, got {:?}", res);
            assert!(res.stdout.contains(expected_fragment), "{path} lost body: {}", res.stdout);
            assert!(!res.stdout.contains("use a real browser"), "{path} misclassified as bot-wall");
            assert!(res.stderr.contains(code_str), "{path} stderr missing status: {}", res.stderr);
        }

        assert!(
            !looks_like_js_or_bot_wall(
                StatusCode::FORBIDDEN,
                "\u{FEFF}{\"error\":\"forbidden\",\"captcha\":\"bom_test\"}",
                "\u{FEFF}{\"error\":\"forbidden\",\"captcha\":\"bom_test\"}"
            ),
            "BOM-prefixed JSON payload must not be misclassified as bot-wall"
        );

        // HTML 403 bot wall still returns exit_code 2
        let bot = fetch_url(mk_opts("/bot/403")).await;
        assert_eq!(bot.exit_code, 2);
        assert!(bot.stdout.contains("use a real browser"));

        srv.abort();
    }

    #[test]
    fn decode_http_text_honors_content_type_charset() {
        assert_eq!(
            extract_content_type_charset("text/html; charset=\"Shift_JIS\"").as_deref(),
            Some("Shift_JIS")
        );
        // "日本語" in Shift_JIS
        let sjis = [0x93, 0xFA, 0x96, 0x7B, 0x8C, 0xEA];
        assert_eq!(decode_http_text(&sjis, Some("shift_jis")), "日本語");

        // UTF-16LE BOM fallback when charset header is absent
        let utf16le_bom = [0xFF, 0xFE, b'H', 0x00, b'i', 0x00];
        assert_eq!(decode_http_text(&utf16le_bom, None), "Hi");
    }
}
