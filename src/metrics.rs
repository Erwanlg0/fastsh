use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
#[cfg(windows)]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    LockFileEx, UnlockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
};
#[cfg(windows)]
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::install::AgentStatus;
use crate::output::FormattedOutput;
use crate::shell::{BatchJob, BatchOutput, RunOutput};

const SCHEMA_VERSION: u8 = 1;
const MAX_LEDGER_BYTES: u64 = 8 * 1024 * 1024;
const ROTATE_KEEP_LINES: usize = 2_000;
const AGY_SPILL_CUTOFF_BYTES: u64 = 10_000;
const DEFAULT_HOST_SPILL_CUTOFF_BYTES: u64 = crate::output::DEFAULT_RUN_MAX_OUTPUT_BYTES as u64;
const LOOP_WINDOW_MS: u64 = 5 * 60 * 1_000;

fn is_host_spill_risk(client: &str, sent_b: u64) -> bool {
    let cutoff = if normalize_client(client) == "antigravity" {
        AGY_SPILL_CUTOFF_BYTES
    } else {
        DEFAULT_HOST_SPILL_CUTOFF_BYTES
    };
    sent_b > cutoff
}
const METRICS_QUEUE_CAPACITY: usize = 256;
const METRICS_FLUSH_BATCH_LIMIT: usize = 64;

static ROTATE_TICK: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricEvent {
    pub v: u8,
    pub ts: u64,
    pub client: String,
    pub project: String,
    pub tool: String,
    #[serde(default)]
    pub ops: Vec<String>,
    pub op_sig: String,
    pub jobs: u32,
    pub builtin: u32,
    pub external: u32,
    pub failed: u32,
    pub timed_out: u32,
    pub reaped: u32,
    pub dag: bool,
    pub web_hits: u32,
    pub web_cached: u32,
    pub effective_raw_b: u64,
    pub web_raw_b: u64,
    pub sent_b: u64,
    pub spilled: bool,
    pub host_spill_risk: bool,
    pub ms: u64,
    pub slowest_ms: u64,
    #[serde(default)]
    pub slowest_op: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TimeWindow {
    #[serde(rename = "24h")]
    H24,
    #[serde(rename = "7d")]
    D7,
    #[serde(rename = "all")]
    All,
}

impl TimeWindow {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "7d" | "week" => Self::D7,
            "all" => Self::All,
            _ => Self::H24,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::H24 => "24h",
            Self::D7 => "7d",
            Self::All => "all",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct NaiveDate {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

impl std::fmt::Display for NaiveDate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl NaiveDate {
    pub fn from_ymd_opt(year: i32, month: u8, day: u8) -> Option<Self> {
        if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
            return None;
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return None;
        }
        Some(Self { year, month, day })
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        let bytes = s.as_bytes();
        if bytes.len() != 10
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || !bytes[..4].iter().all(u8::is_ascii_digit)
            || !bytes[5..7].iter().all(u8::is_ascii_digit)
            || !bytes[8..10].iter().all(u8::is_ascii_digit)
        {
            return Err(format!("invalid date '{s}': expected YYYY-MM-DD"));
        }
        let year: i32 = s[..4]
            .parse()
            .map_err(|_| format!("invalid date '{s}': expected YYYY-MM-DD"))?;
        let month: u8 = s[5..7]
            .parse()
            .map_err(|_| format!("invalid date '{s}': expected YYYY-MM-DD"))?;
        let day: u8 = s[8..10]
            .parse()
            .map_err(|_| format!("invalid date '{s}': expected YYYY-MM-DD"))?;
        Self::from_ymd_opt(year, month, day)
            .ok_or_else(|| format!("invalid calendar date '{s}'"))
    }

    pub fn local_start_ms(self) -> u64 {
        local_ymd_hms_ms(self.year, self.month, self.day, 0, 0, 0, 0)
    }

    pub fn local_end_ms(self) -> u64 {
        local_ymd_hms_ms(self.year, self.month, self.day, 23, 59, 59, 999)
    }
}

fn is_leap_year(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days / days-from-civil (UTC fallback).
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = year as i64 - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(windows)]
#[repr(C)]
struct SystemTimeWin {
    w_year: u16,
    w_month: u16,
    w_day_of_week: u16,
    w_day: u16,
    w_hour: u16,
    w_minute: u16,
    w_second: u16,
    w_milliseconds: u16,
}

#[cfg(windows)]
#[repr(C)]
struct FileTimeWin {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn TzSpecificLocalTimeToSystemTime(
        lp_time_zone_information: *const core::ffi::c_void,
        lp_local_time: *const SystemTimeWin,
        lp_universal_time: *mut SystemTimeWin,
    ) -> i32;
    fn SystemTimeToFileTime(
        lp_system_time: *const SystemTimeWin,
        lp_file_time: *mut FileTimeWin,
    ) -> i32;
}

fn local_ymd_hms_ms(
    year: i32,
    month: u8,
    day: u8,
    hour: u16,
    minute: u16,
    second: u16,
    ms: u16,
) -> u64 {
    #[cfg(windows)]
    {
        const UNIX_EPOCH_WINDOWS_TICKS: u64 = 116_444_736_000_000_000;
        let local_st = SystemTimeWin {
            w_year: year as u16,
            w_month: month as u16,
            w_day_of_week: 0,
            w_day: day as u16,
            w_hour: hour,
            w_minute: minute,
            w_second: second,
            w_milliseconds: ms,
        };
        let mut utc_st = SystemTimeWin {
            w_year: 0,
            w_month: 0,
            w_day_of_week: 0,
            w_day: 0,
            w_hour: 0,
            w_minute: 0,
            w_second: 0,
            w_milliseconds: 0,
        };
        let mut ft = FileTimeWin {
            dw_low_date_time: 0,
            dw_high_date_time: 0,
        };
        let ok = unsafe {
            TzSpecificLocalTimeToSystemTime(std::ptr::null(), &local_st, &mut utc_st) != 0
                && SystemTimeToFileTime(&utc_st, &mut ft) != 0
        };
        if ok {
            let ticks = ((ft.dw_high_date_time as u64) << 32) | (ft.dw_low_date_time as u64);
            return ticks.saturating_sub(UNIX_EPOCH_WINDOWS_TICKS) / 10_000;
        }
    }
    let days = days_from_civil(year, month, day).max(0) as u64;
    days * 86_400_000
        + (hour as u64) * 3_600_000
        + (minute as u64) * 60_000
        + (second as u64) * 1_000
        + (ms as u64)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DateRange {
    pub from: Option<NaiveDate>,
    pub to: Option<NaiveDate>,
}

impl DateRange {
    pub fn new(from: Option<NaiveDate>, to: Option<NaiveDate>) -> Result<Self, String> {
        if let (Some(f), Some(t)) = (from, to) {
            if f > t {
                return Err(format!(
                    "invalid date range: 'from' ({f}) cannot be after 'to' ({t})"
                ));
            }
        }
        Ok(Self { from, to })
    }

    pub fn parse(from: Option<&str>, to: Option<&str>) -> Result<Self, String> {
        let parsed_from = match from.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(NaiveDate::parse(s)?),
            None => None,
        };
        let parsed_to = match to.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(NaiveDate::parse(s)?),
            None => None,
        };
        Self::new(parsed_from, parsed_to)
    }

    pub fn is_empty(&self) -> bool {
        self.from.is_none() && self.to.is_none()
    }

    pub fn bounds_ms(&self) -> (Option<u64>, Option<u64>) {
        (
            self.from.map(NaiveDate::local_start_ms),
            self.to.map(NaiveDate::local_end_ms),
        )
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MeasuredTotals {
    pub events: u64,
    pub commands: u64,
    pub batches: u64,
    pub dag_batches: u64,
    pub turns_avoided: u64,
    pub avg_batch_size: f64,
    pub builtin_jobs: u64,
    pub external_jobs: u64,
    pub builtin_pct: f64,
    pub failed_jobs: u64,
    pub timed_out_jobs: u64,
    pub reaped_helpers: u64,
    pub web_hits: u64,
    pub web_cached: u64,
    pub effective_raw_b: u64,
    pub web_raw_b: u64,
    pub sent_b: u64,
    pub bytes_saved: u64,
    pub web_trimmed_b: u64,
    pub shell_trimmed_b: u64,
    pub compression_ratio: f64,
    pub est_tokens_saved: u64,
    pub median_ms: u64,
    pub p95_ms: u64,
    pub total_exec_ms: u64,
    pub spills: u64,
    pub host_spill_risks: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeBucket {
    pub start_ms: u64,
    pub end_ms: u64,
    pub events: u64,
    pub commands: u64,
    pub turns_avoided: u64,
    pub bytes_saved: u64,
    pub sent_b: u64,
    pub spills: u64,
    pub failures: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientRow {
    pub id: String,
    pub name: String,
    pub detected: bool,
    pub configured: bool,
    pub last_seen_ms: Option<u64>,
    pub events: u64,
    pub commands: u64,
    pub turns_avoided: u64,
    pub bytes_saved: u64,
    pub avg_ms: u64,
    pub failed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectRow {
    pub project: String,
    pub events: u64,
    pub commands: u64,
    pub bytes_saved: u64,
    pub effective_raw_b: u64,
    pub sent_b: u64,
    pub fail_pct: f64,
    pub avg_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticAlert {
    pub severity: &'static str,
    pub kind: &'static str,
    pub title: String,
    pub detail: String,
    pub client: Option<String>,
    pub project: Option<String>,
    #[serde(default)]
    pub params: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct RatePreset {
    pub id: &'static str,
    pub label: &'static str,
    pub rate: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct SavingsConfig {
    pub preset: &'static str,
    pub rate_per_m: f64,
    pub spawn_ms: f64,
    pub turn_s: f64,
    pub bytes_per_token: f64,
    pub turn_k_tokens: f64,
    pub presets: &'static [RatePreset],
}

pub const DEFAULT_RATE_PRESETS: &[RatePreset] = &[
    RatePreset {
        id: "gemini",
        label: "Gemini",
        rate: 1.25,
    },
    RatePreset {
        id: "claude",
        label: "Claude",
        rate: 3.00,
    },
    RatePreset {
        id: "chatgpt",
        label: "ChatGPT",
        rate: 2.50,
    },
];

pub const DEFAULT_SAVINGS_CONFIG: SavingsConfig = SavingsConfig {
    preset: "gemini",
    rate_per_m: 1.25,
    spawn_ms: 300.0,
    turn_s: 2.5,
    bytes_per_token: 3.8,
    turn_k_tokens: 10.0,
    presets: DEFAULT_RATE_PRESETS,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SavingsEstimate {
    pub trimmed_tokens: u64,
    pub turn_tokens: u64,
    pub total_tokens: u64,
    pub rate_per_m: f64,
    pub money_usd: f64,
    pub time_sec: f64,
}

impl SavingsConfig {
    pub fn preset_label(&self, id: &str) -> &'static str {
        self.presets
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.label)
            .unwrap_or("Gemini")
    }

    pub fn effective_preset(
        &self,
        agents: &[AgentStatus],
        by_client: &[ClientRow],
    ) -> (&'static str, f64) {
        let lookup = |cid: &str| -> Option<(&'static str, f64)> {
            let pid = agents
                .iter()
                .find(|a| a.id == cid)
                .and_then(|a| a.default_preset)
                .or_else(|| crate::agents::default_preset(cid))?;
            let p = self.presets.iter().find(|p| p.id == pid)?;
            Some((p.id, p.rate))
        };
        for c in by_client {
            if c.events > 0 {
                if let Some(found) = lookup(&c.id) {
                    return found;
                }
            }
        }
        for c in by_client {
            if c.configured {
                if let Some(found) = lookup(&c.id) {
                    return found;
                }
            }
        }
        for a in agents {
            if a.configured {
                if let Some(found) = lookup(a.id) {
                    return found;
                }
            }
        }
        (self.preset, self.rate_per_m)
    }

    pub fn estimate(&self, totals: &MeasuredTotals, rate_override: Option<f64>) -> SavingsEstimate {
        let trimmed_tokens =
            ((totals.bytes_saved as f64) / self.bytes_per_token.max(1.0)).round() as u64;
        let turn_tokens =
            ((totals.turns_avoided as f64) * self.turn_k_tokens * 1_000.0).round() as u64;
        let total_tokens = trimmed_tokens + turn_tokens;
        let rate_per_m = rate_override.unwrap_or(self.rate_per_m);
        let money_usd = (total_tokens as f64 / 1_000_000.0) * rate_per_m;
        let time_sec = (totals.turns_avoided as f64) * self.turn_s
            + (totals.builtin_jobs as f64) * (self.spawn_ms / 1_000.0);
        SavingsEstimate {
            trimmed_tokens,
            turn_tokens,
            total_tokens,
            rate_per_m,
            money_usd,
            time_sec,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardSnapshot {
    pub window: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_date: Option<String>,
    pub now_ms: u64,
    pub client_filter: Option<String>,
    pub project_filter: Option<String>,
    pub total_ledger_events: u64,
    pub filtered_events: u64,
    pub latest_ts: u64,
    pub available_clients: Vec<String>,
    pub available_projects: Vec<String>,
    pub totals: MeasuredTotals,
    pub savings_config: SavingsConfig,
    pub buckets: Vec<TimeBucket>,
    pub agents: Vec<AgentStatus>,
    pub by_client: Vec<ClientRow>,
    pub by_project: Vec<ProjectRow>,
    pub alerts: Vec<DiagnosticAlert>,
    pub recent: Vec<MetricEvent>,
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn metrics_enabled() -> bool {
    #[cfg(test)]
    {
        false
    }
    #[cfg(not(test))]
    {
        !crate::install::env_flag_enabled("FASTSH_NO_METRICS")
    }
}

pub fn metrics_path() -> PathBuf {
    if let Ok(p) = std::env::var("FASTSH_METRICS_PATH") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local).join("fastsh").join("metrics.jsonl");
        }
    }
    std::env::temp_dir().join("fastsh").join("metrics.jsonl")
}

pub fn record_event(event: &MetricEvent) {
    if !metrics_enabled() {
        return;
    }
    record_event_to_path(&metrics_path(), event);
}

enum WriterCommand {
    Record {
        path: PathBuf,
        event: Box<MetricEvent>,
    },
    #[cfg(test)]
    Flush(std::sync::mpsc::SyncSender<()>),
}

struct WriterChannel {
    tx: Option<tokio::sync::mpsc::Sender<WriterCommand>>,
    closed: bool,
}

/// Bounded coalescing background writer that keeps metrics disk I/O and ledger rotation off Tokio workers.
pub struct MetricsWriter {
    channel: RwLock<WriterChannel>,
    handle: Mutex<Option<thread::JoinHandle<()>>>,
    capacity: usize,
    dropped: AtomicU64,
    path_override: Option<PathBuf>,
}

impl Default for MetricsWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsWriter {
    pub fn new() -> Self {
        Self::with_capacity(METRICS_QUEUE_CAPACITY)
    }

    #[cfg(test)]
    pub fn with_path(path: PathBuf) -> Self {
        let mut w = Self::with_capacity(METRICS_QUEUE_CAPACITY);
        w.path_override = Some(path);
        w
    }

    fn with_capacity(capacity: usize) -> Self {
        Self {
            channel: RwLock::new(WriterChannel {
                tx: None,
                closed: false,
            }),
            handle: Mutex::new(None),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
            path_override: None,
        }
    }

    pub fn record(&self, event: MetricEvent) -> bool {
        if let Some(ref path) = self.path_override {
            return self.enqueue_to_path(path.clone(), event);
        }
        if !metrics_enabled() {
            return false;
        }
        self.enqueue_to_path(metrics_path(), event)
    }

    #[allow(dead_code)]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub(crate) fn enqueue_to_path(&self, path: PathBuf, event: MetricEvent) -> bool {
        let cmd = WriterCommand::Record {
            path,
            event: Box::new(event),
        };
        {
            let ch = self.channel.read();
            if ch.closed {
                return false;
            }
            if let Some(tx) = ch.tx.as_ref() {
                if tx.try_send(cmd).is_ok() {
                    return true;
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }

        let mut ch = self.channel.write();
        if ch.closed {
            return false;
        }
        if ch.tx.is_none() {
            let (tx, rx) = tokio::sync::mpsc::channel::<WriterCommand>(self.capacity);
            let Ok(handle) = thread::Builder::new()
                .name("fastsh-metrics".to_string())
                .spawn(move || run_writer_loop(rx))
            else {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            *self.handle.lock() = Some(handle);
            ch.tx = Some(tx);
        }
        let Some(tx) = ch.tx.as_ref() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        if tx.try_send(cmd).is_ok() {
            true
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    #[cfg(test)]
    fn flush(&self, timeout: std::time::Duration) -> bool {
        let tx = {
            let ch = self.channel.read();
            if ch.closed {
                return true;
            }
            ch.tx.clone()
        };
        let Some(tx) = tx else {
            return true;
        };
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel::<()>(1);
        if tx.blocking_send(WriterCommand::Flush(ack_tx)).is_err() {
            return false;
        }
        ack_rx.recv_timeout(timeout).is_ok()
    }

    pub fn shutdown(&self) {
        let tx = {
            let mut ch = self.channel.write();
            ch.closed = true;
            ch.tx.take()
        };
        let handle = self.handle.lock().take();
        drop(tx);
        if let Some(handle) = handle {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for MetricsWriter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn crosses_rotate_boundary(prev: u64, count: u64) -> bool {
    if count == 0 {
        return false;
    }
    prev.is_multiple_of(64) || (prev / 64) != (prev.saturating_add(count).saturating_sub(1) / 64)
}

const LEDGER_LOCK_TIMEOUT: Duration = Duration::from_millis(200);

struct LedgerLockGuard {
    #[cfg_attr(not(windows), allow(dead_code))]
    file: File,
}

#[cfg(windows)]
impl Drop for LedgerLockGuard {
    fn drop(&mut self) {
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        unsafe {
            UnlockFileEx(
                self.file.as_raw_handle() as HANDLE,
                0,
                u32::MAX,
                u32::MAX,
                &mut ov,
            );
        }
    }
}

fn ledger_lock_path(path: &Path) -> PathBuf {
    path.with_file_name(format!(
        "{}.lock",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("metrics.jsonl")
    ))
}

fn acquire_ledger_lock(path: &Path, exclusive: bool) -> Option<LedgerLockGuard> {
    acquire_ledger_lock_with_timeout(path, exclusive, LEDGER_LOCK_TIMEOUT)
}

fn acquire_ledger_lock_with_timeout(
    path: &Path,
    exclusive: bool,
    timeout: Duration,
) -> Option<LedgerLockGuard> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let lock_path = ledger_lock_path(path);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .ok()?;
    #[cfg(windows)]
    {
        let flags =
            LOCKFILE_FAIL_IMMEDIATELY | if exclusive { LOCKFILE_EXCLUSIVE_LOCK } else { 0 };
        let deadline = Instant::now() + timeout;
        let mut backoff_ms = 2u64;
        loop {
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            let ok = unsafe {
                LockFileEx(
                    file.as_raw_handle() as HANDLE,
                    flags,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut ov,
                )
            };
            if ok != 0 {
                return Some(LedgerLockGuard { file });
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_LOCK_VIOLATION as i32) {
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let sleep_dur =
                Duration::from_millis(backoff_ms).min(deadline.saturating_duration_since(now));
            thread::sleep(sleep_dur);
            backoff_ms = (backoff_ms * 2).min(10);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (exclusive, timeout);
        Some(LedgerLockGuard { file })
    }
}

fn append_bytes_and_maybe_rotate(path: &Path, bytes: &[u8], count: u64) {
    if bytes.is_empty() || count == 0 {
        return;
    }
    let Some(_lock) = acquire_ledger_lock(path, true) else {
        return;
    };
    let opened = match OpenOptions::new().create(true).append(true).open(path) {
        Ok(f) => Ok(f),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            OpenOptions::new().create(true).append(true).open(path)
        }
        Err(err) => Err(err),
    };
    let mut needs_rotate_check = false;
    if let Ok(mut f) = opened {
        let _ = f.write_all(bytes);
        let prev = ROTATE_TICK.fetch_add(count, Ordering::Relaxed);
        if crosses_rotate_boundary(prev, count) {
            needs_rotate_check = f
                .metadata()
                .map(|m| m.len() > MAX_LEDGER_BYTES)
                .unwrap_or(true);
        }
    } else {
        let prev = ROTATE_TICK.fetch_add(count, Ordering::Relaxed);
        if crosses_rotate_boundary(prev, count) {
            needs_rotate_check = true;
        }
    }
    if needs_rotate_check {
        maybe_rotate_ledger(path);
    }
}

fn flush_pending_batch(pending_path: &mut Option<PathBuf>, buf: &mut Vec<u8>, count: &mut u64) {
    if let Some(path) = pending_path.take() {
        append_bytes_and_maybe_rotate(&path, buf, *count);
    }
    buf.clear();
    *count = 0;
}

fn run_writer_loop(mut rx: tokio::sync::mpsc::Receiver<WriterCommand>) {
    let mut pending_path: Option<PathBuf> = None;
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut count: u64 = 0;

    while let Some(first) = rx.blocking_recv() {
        let mut drained = 0usize;
        let mut current = Some(first);
        while let Some(cmd) = current.take() {
            match cmd {
                WriterCommand::Record { path, event } => {
                    if let Ok(line) = serde_json::to_string(&event) {
                        if pending_path.as_ref().is_some_and(|p| p != &path) {
                            flush_pending_batch(&mut pending_path, &mut buf, &mut count);
                        }
                        if pending_path.is_none() {
                            pending_path = Some(path);
                        }
                        buf.extend_from_slice(line.as_bytes());
                        buf.push(b'\n');
                        count += 1;
                    }
                }
                #[cfg(test)]
                WriterCommand::Flush(ack) => {
                    flush_pending_batch(&mut pending_path, &mut buf, &mut count);
                    let _ = ack.send(());
                }
            }
            drained += 1;
            if drained >= METRICS_FLUSH_BATCH_LIMIT {
                break;
            }
            current = rx.try_recv().ok();
        }
        flush_pending_batch(&mut pending_path, &mut buf, &mut count);
    }
}

pub fn record_event_to_path(path: &Path, event: &MetricEvent) {
    let Ok(mut line) = serde_json::to_string(event) else {
        return;
    };
    line.push('\n');
    append_bytes_and_maybe_rotate(path, line.as_bytes(), 1);
}

fn trim_ascii_slice(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn maybe_rotate_ledger(path: &Path) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.len() <= MAX_LEDGER_BYTES {
        return;
    }
    let Ok(raw) = fs::read(path) else {
        return;
    };
    let mut end = raw.len();
    let mut kept_rev: Vec<&[u8]> = Vec::with_capacity(ROTATE_KEEP_LINES);
    let mut kept_bytes = 0usize;
    let mut saw_earlier_valid = false;
    while end > 0 {
        let line_start = match memchr::memrchr(b'\n', &raw[..end]) {
            Some(nl) => nl + 1,
            None => 0,
        };
        let trimmed = trim_ascii_slice(&raw[line_start..end]);
        end = line_start.saturating_sub(1);
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(line_str) = std::str::from_utf8(trimmed) {
            if serde_json::from_str::<MetricEvent>(line_str).is_ok() {
                if kept_rev.len() < ROTATE_KEEP_LINES {
                    kept_bytes = kept_bytes.saturating_add(trimmed.len() + 1);
                    kept_rev.push(trimmed);
                } else {
                    saw_earlier_valid = true;
                    break;
                }
            }
        }
    }
    if kept_rev.is_empty() || (!saw_earlier_valid && kept_bytes > MAX_LEDGER_BYTES as usize) {
        return;
    }
    let mut trimmed_out = Vec::with_capacity(kept_bytes);
    for line in kept_rev.into_iter().rev() {
        trimmed_out.extend_from_slice(line);
        trimmed_out.push(b'\n');
    }
    let _ = crate::atomic_fs::write_atomic_safe(path, &trimmed_out, None, false);
}

pub fn read_events_from_path(path: &Path) -> Vec<MetricEvent> {
    if !path.exists() && !ledger_lock_path(path).exists() {
        return Vec::new();
    }
    let _lock = acquire_ledger_lock(path, false);
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|line| {
            let t = line.trim();
            if t.is_empty() {
                None
            } else {
                serde_json::from_str::<MetricEvent>(t).ok()
            }
        })
        .collect()
}

#[cfg(test)]
pub fn reset_metrics_at_path(path: &Path) -> Result<(), String> {
    let Some(_lock) = acquire_ledger_lock(path, true) else {
        return Err("metrics ledger is busy (lock timed out)".to_string());
    };
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => fs::write(path, b"").map_err(|e| format!("failed to clear ledger: {e}")),
    }
}

pub fn alerts_cleared_path(path: &Path) -> PathBuf {
    path.with_file_name(format!(
        "{}.alerts-cleared",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("metrics.jsonl")
    ))
}

pub fn read_alerts_cleared_ms(path: &Path) -> u64 {
    let marker = alerts_cleared_path(path);
    let Ok(raw) = fs::read_to_string(marker) else {
        return 0;
    };
    raw.trim().parse::<u64>().unwrap_or(0)
}

pub fn clear_alerts_at_path(path: &Path, cleared_ms: u64) -> Result<(), String> {
    let marker = alerts_cleared_path(path);
    if let Some(parent) = marker.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let payload = format!("{cleared_ms}\n");
    crate::atomic_fs::write_atomic_safe(&marker, payload.as_bytes(), None, false)
        .map(|_| ())
        .map_err(|e| format!("failed to clear alerts: {e}"))
}

pub use crate::agents::normalize_client;
#[cfg(test)]
pub(crate) use crate::agents::resolve_mcp_client_with_env;

pub fn resolve_mcp_client(raw: &str) -> String {
    crate::agents::resolve_mcp_client_with_env(raw, std::env::vars())
}

fn client_display_name(id: &str) -> String {
    crate::agents::display_name(id).to_string()
}

fn normalize_path_for_home_cmp(raw: &str) -> String {
    let mut s = raw.trim().replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    // Convert MSYS `/c\Users\...` -> `c:\Users\...`
    if s.len() >= 3
        && s.as_bytes()[0] == b'\\'
        && s.as_bytes()[1].is_ascii_alphabetic()
        && s.as_bytes()[2] == b'\\'
    {
        let drive = (s.as_bytes()[1] as char).to_ascii_lowercase();
        s = format!("{drive}:{}", &s[2..]);
    } else if s.len() == 2 && s.as_bytes()[0] == b'\\' && s.as_bytes()[1].is_ascii_alphabetic() {
        let drive = (s.as_bytes()[1] as char).to_ascii_lowercase();
        s = format!("{drive}:");
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    if s.len() > 1 && !s.ends_with(":\\") {
        s = s.trim_end_matches('\\').to_string();
    }
    s.to_ascii_lowercase()
}

fn is_user_profile_root_shape(norm_lower: &str) -> bool {
    let parts: Vec<&str> = norm_lower
        .split('\\')
        .filter(|seg| !seg.is_empty())
        .collect();
    // `c:\users\<name>` (3 parts) or `\users\<name>` / `\home\<name>` (2 parts)
    (parts.len() == 3
        && parts[0].len() == 2
        && parts[0].ends_with(':')
        && parts[1] == "users")
        || (parts.len() == 2 && (parts[0] == "users" || parts[0] == "home"))
}

fn sanitize_project_with_home(cwd: Option<&str>, user_home: Option<&str>) -> String {
    let raw_owned;
    let raw_path = match cwd.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(s) => s,
        None => match std::env::current_dir() {
            Ok(p) => {
                raw_owned = p.to_string_lossy().into_owned();
                &raw_owned
            }
            Err(_) => return "workspace".to_string(),
        },
    };

    if raw_path == "~" {
        return "~".to_string();
    }
    let norm_cwd = normalize_path_for_home_cmp(raw_path);
    if !norm_cwd.is_empty() {
        if let Some(home) = user_home.map(str::trim).filter(|s| !s.is_empty()) {
            let norm_home = normalize_path_for_home_cmp(home);
            if !norm_home.is_empty() && norm_cwd == norm_home {
                return "~".to_string();
            }
        }
        if is_user_profile_root_shape(&norm_cwd) {
            return "~".to_string();
        }
    }

    let trimmed = raw_path.trim_end_matches(['/', '\\']);
    let leaf = trimmed
        .rsplit(['/', '\\'])
        .next()
        .map(str::trim)
        .unwrap_or("");
    if leaf.is_empty() || (leaf.len() == 2 && leaf.ends_with(':')) {
        return "workspace".to_string();
    }

    let cleaned: String = leaf
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    if cleaned.is_empty() || cleaned.chars().all(|c| c == '_' || c == '.') {
        "workspace".to_string()
    } else {
        cleaned
    }
}

pub fn sanitize_project(cwd: Option<&str>) -> String {
    let home = std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()));
    sanitize_project_with_home(cwd, home.as_deref())
}

fn is_env_assignment_tok(tok: &str) -> bool {
    if let Some((name, _)) = tok.split_once('=') {
        !name.is_empty()
            && !name.starts_with('-')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
    } else {
        false
    }
}

fn is_in_process_builtin_op(verb: &str) -> bool {
    matches!(
        verb,
        ":" | "awk"
            | "basename"
            | "cat"
            | "cd"
            | "compact"
            | "cp"
            | "cut"
            | "date"
            | "diff"
            | "dirname"
            | "du"
            | "echo"
            | "env"
            | "exit"
            | "export"
            | "false"
            | "fd"
            | "fetch"
            | "find"
            | "fold"
            | "grep"
            | "head"
            | "hostname"
            | "iconv"
            | "jq"
            | "ls"
            | "md5sum"
            | "mkdir"
            | "mv"
            | "nl"
            | "outline"
            | "printenv"
            | "printf"
            | "pwd"
            | "realpath"
            | "rg"
            | "rm"
            | "sed"
            | "set"
            | "sha1sum"
            | "sha256sum"
            | "sha384sum"
            | "sha512sum"
            | "shopt"
            | "sleep"
            | "slice"
            | "sort"
            | "stat"
            | "tail"
            | "tee"
            | "test"
            | "time"
            | "touch"
            | "tr"
            | "true"
            | "uniq"
            | "unset"
            | "wc"
            | "websearch"
            | "which"
            | "whoami"
            | "xargs"
    )
}

/// Environment setup, no-op, and guard verbs that precede the real work of a command line
/// (`export X=1 && …`, `source venv/bin/activate && …`, `[ -f x ] && …`, `true && …`).
fn is_shell_preamble_op(verb: &str) -> bool {
    matches!(
        verb,
        ":" | "export"
            | "unset"
            | "cd"
            | "set"
            | "shopt"
            | "source"
            | "pushd"
            | "popd"
            | "ulimit"
            | "umask"
            | "trap"
            | "alias"
            | "unalias"
            | "declare"
            | "local"
            | "readonly"
            | "typeset"
            | "test"
            | "true"
    )
}

/// Picks the op a command's time and failures should be attributed to: the first op that is not
/// shell preamble and, when an external process ran, the first external one (a known tool before
/// the anonymized `cmd`). A preamble-only command falls back to its own first verb.
fn select_primary_op_ref(ops: &[String], prefer_external: bool) -> Option<&str> {
    let substantive = || {
        ops.iter()
            .map(String::as_str)
            .filter(|op| !is_shell_preamble_op(op))
    };
    if prefer_external {
        if let Some(op) = substantive()
            .filter(|op| !is_in_process_builtin_op(op))
            .min_by_key(|op| *op == "cmd")
        {
            return Some(op);
        }
    }
    substantive()
        .next()
        .or_else(|| ops.first().map(String::as_str))
}

fn select_primary_op(ops: &[String], prefer_external: bool) -> Option<String> {
    select_primary_op_ref(ops, prefer_external).map(str::to_string)
}

fn is_known_op_verb(verb: &str) -> bool {
    is_in_process_builtin_op(verb)
        || matches!(
            verb,
            // Self & web
            "fastsh"
                | "curl"
                | "wget"
            // Shell setup verbs & command wrappers (see `is_shell_preamble_op` / `is_command_wrapper`)
            | "alias"
            | "declare"
            | "local"
            | "nice"
            | "nohup"
            | "popd"
            | "pushd"
            | "readonly"
            | "source"
            | "sudo"
            | "timeout"
            | "trap"
            | "typeset"
            | "ulimit"
            | "umask"
            | "unalias"
            // Build, package, test & language tools
            | "bun"
            | "bundle"
            | "cargo"
            | "clang"
            | "clang-format"
            | "clippy"
            | "cmake"
            | "composer"
            | "deno"
            | "dotnet"
            | "eslint"
            | "g++"
            | "gcc"
            | "go"
            | "gofmt"
            | "gradle"
            | "java"
            | "javac"
            | "jest"
            | "lune"
            | "make"
            | "msbuild"
            | "mvn"
            | "mypy"
            | "ninja"
            | "node"
            | "npm"
            | "npx"
            | "php"
            | "pip"
            | "pip3"
            | "pnpm"
            | "prettier"
            | "py"
            | "pytest"
            | "python"
            | "python3"
            | "rojo"
            | "ruby"
            | "ruff"
            | "rustc"
            | "rustfmt"
            | "rustup"
            | "selene"
            | "stylua"
            | "tsc"
            | "uv"
            | "vitest"
            | "yarn"
            | "zig"
            // Git / VCS
            | "gh"
            | "git"
            | "glab"
            | "hg"
            | "svn"
            // Shells & common system/cloud CLIs
            | "7z"
            | "aws"
            | "az"
            | "bash"
            | "cf"
            | "choco"
            | "cmd"
            | "dir"
            | "docker"
            | "gcloud"
            | "helm"
            | "kubectl"
            | "mklink"
            | "netstat"
            | "ping"
            | "podman"
            | "powershell"
            | "pwsh"
            | "robocopy"
            | "rsync"
            | "scoop"
            | "scp"
            | "sh"
            | "ssh"
            | "tar"
            | "taskkill"
            | "tasklist"
            | "terraform"
            | "type"
            | "unzip"
            | "where"
            | "winget"
            | "wrangler"
            | "wsl"
            | "xcopy"
            | "yq"
            | "zip"
            | "zsh"
    )
}

fn clean_verb(raw: &str) -> Option<String> {
    let stripped_quotes = raw.trim_matches(['"', '\'', '`', '(', ')', '{', '}']);
    if stripped_quotes.is_empty()
        || stripped_quotes.contains("://")
        || stripped_quotes.starts_with('$')
        || stripped_quotes.starts_with('<')
        || stripped_quotes.starts_with('>')
        || stripped_quotes.starts_with('-')
    {
        return None;
    }
    let leaf = stripped_quotes
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(stripped_quotes);
    let mut low = leaf.to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".ps1"] {
        if low.ends_with(ext) && low.len() > ext.len() {
            low.truncate(low.len() - ext.len());
            break;
        }
    }
    let clean: String = low
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(20)
        .collect();
    if clean.is_empty() || clean.starts_with('-') {
        None
    } else if is_known_op_verb(&clean) {
        Some(clean)
    } else {
        Some("cmd".to_string())
    }
}

fn split_unquoted_commands(cmd: &str) -> Vec<String> {
    let chars: Vec<char> = cmd.chars().collect();
    let mut segs = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if in_single {
            cur.push(c);
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if c == '\\' && i + 1 < chars.len() {
                cur.push(c);
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            cur.push(c);
            if c == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match c {
            '\\' if i + 1 < chars.len() => {
                cur.push(c);
                cur.push(chars[i + 1]);
                i += 2;
            }
            '\'' => {
                in_single = true;
                cur.push(c);
                i += 1;
            }
            '"' => {
                in_double = true;
                cur.push(c);
                i += 1;
            }
            '#' if cur.is_empty()
                || cur
                    .chars()
                    .last()
                    .is_some_and(|p| p.is_whitespace() || matches!(p, '(' | '{')) =>
            {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '|' | ';' | '\n' => {
                if !cur.trim().is_empty() {
                    segs.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
                if c == '|' && i + 1 < chars.len() && chars[i + 1] == '|' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            '&' if i + 1 < chars.len() && chars[i + 1] == '&' => {
                if !cur.trim().is_empty() {
                    segs.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
                i += 2;
            }
            _ => {
                cur.push(c);
                i += 1;
            }
        }
    }
    if !cur.trim().is_empty() {
        segs.push(cur);
    }
    segs
}

fn split_unquoted_tokens(seg: &str) -> Vec<String> {
    let chars: Vec<char> = seg.chars().collect();
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if in_single {
            cur.push(c);
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if c == '\\' && i + 1 < chars.len() {
                cur.push(c);
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            cur.push(c);
            if c == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if c == '\'' {
            in_single = true;
            cur.push(c);
            i += 1;
        } else if c == '"' {
            in_double = true;
            cur.push(c);
            i += 1;
        } else if c.is_whitespace() {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
            i += 1;
        } else {
            cur.push(c);
            i += 1;
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    toks
}

/// Extracts up to 4 unique primary command verbs without preserving any arguments or paths.
pub fn extract_primary_ops(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for seg in split_unquoted_commands(cmd) {
        if let Some(verb) = segment_primary_verb(&seg) {
            if seen.insert(verb.clone()) {
                out.push(verb);
                if out.len() >= 4 {
                    return out;
                }
            }
        }
    }
    out
}

/// Tokens that never name the command of a segment: grouping, negation, env assignments,
/// and shell control keywords.
fn is_segment_skip_tok(tok: &str) -> bool {
    matches!(
        tok,
        "!" | "("
            | ")"
            | "{"
            | "}"
            | "&"
            | ";;"
            | "if"
            | "then"
            | "else"
            | "elif"
            | "fi"
            | "while"
            | "until"
            | "do"
            | "done"
            | "esac"
    ) || is_env_assignment_tok(tok)
}

/// Recognizes a POSIX redirection token (`>`, `>>`, `<`, `<<`, `<<<`, `<>`, `&>`, `&>>`, `2>&1`, `>/dev/null`).
/// Returns `Some(needs_next_token)` when the token is a leading redirection.
fn parse_leading_redirect(tok: &str) -> Option<bool> {
    let bytes = tok.as_bytes();
    let mut idx = 0;
    if bytes.first() == Some(&b'&') && bytes.get(1) == Some(&b'>') {
        idx = 1;
    } else {
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
    }
    let rest = &tok[idx..];
    let op_len = if rest.starts_with("<<<") {
        3
    } else if rest.starts_with(">>")
        || rest.starts_with("<<")
        || rest.starts_with("<>")
        || rest.starts_with(">&")
        || rest.starts_with("<&")
        || rest.starts_with(">|")
    {
        2
    } else if rest.starts_with('>') || rest.starts_with('<') {
        1
    } else {
        return None;
    };
    Some(rest.len() == op_len)
}

/// Commands and shell prefixes that launch the command named by their remaining arguments.
fn is_command_wrapper(verb: &str) -> bool {
    matches!(
        verb,
        "env" | "nice" | "nohup" | "sudo" | "timeout" | "time" | "command" | "exec" | "builtin"
    )
}

/// Whether `flag` of `wrapper` consumes the following token as its value.
fn wrapper_flag_takes_value(wrapper: &str, flag: &str) -> bool {
    match wrapper {
        "env" => matches!(flag, "-u" | "-C" | "-S" | "--unset" | "--chdir" | "--split-string"),
        "nice" => matches!(flag, "-n" | "--adjustment"),
        "timeout" => matches!(flag, "-s" | "-k" | "--signal" | "--kill-after"),
        "exec" => flag == "-a",
        "sudo" => matches!(
            flag,
            "-u" | "-g"
                | "-C"
                | "-D"
                | "-p"
                | "-r"
                | "-t"
                | "-T"
                | "-U"
                | "--user"
                | "--group"
                | "--close-from"
                | "--chdir"
                | "--prompt"
                | "--role"
                | "--type"
                | "--command-timeout"
                | "--other-user"
        ),
        _ => false,
    }
}

/// Returns the primary verb of one command segment, or `None` when it holds no command.
///
/// Looks through wrappers (`env VAR=1 cargo test` -> `cargo`, `timeout 60 npm test` -> `npm`,
/// `command -v cargo` -> `cargo`, `time -p cargo test` -> `cargo`, `exec -a x python` -> `python`),
/// skips leading redirections (`2>&1 cargo test`), compound `for`/`case` headers, and maps
/// `[` / `[[` to `test`, `.` to `source`, and `:` to `:`. Wrapper flag values are skipped
/// and never recorded.
fn segment_primary_verb(seg: &str) -> Option<String> {
    let mut outer_wrapper: Option<String> = None;
    let mut wrapper: Option<String> = None;
    let mut wrapper_accepts_flags = false;
    let mut skip_value = false;
    let mut skip_positional = 0u8;
    let mut in_case_header = 0u8; // 2 = expecting subject word, 1 = expecting `in`

    for tok in split_unquoted_tokens(seg) {
        if skip_value {
            skip_value = false;
            continue;
        }
        if in_case_header == 2 {
            in_case_header = 1;
            continue;
        }
        if in_case_header == 1 {
            in_case_header = 0;
            if tok == "in" {
                continue;
            }
        }
        if wrapper.is_none() {
            if tok == "for" {
                // `for VAR in ...` consumes the entire segment before `;` / newline.
                return None;
            }
            if tok == "case" {
                in_case_header = 2;
                continue;
            }
            if let Some(needs_target) = parse_leading_redirect(&tok) {
                skip_value = needs_target;
                continue;
            }
            if tok.ends_with(')')
                && tok != ")"
                && !tok.starts_with('(')
                && !tok.starts_with('$')
            {
                // Case arm pattern like `win*)` or `*)`.
                continue;
            }
        }
        if is_segment_skip_tok(&tok) {
            continue;
        }
        if let Some(w) = wrapper.as_deref() {
            if wrapper_accepts_flags && tok.starts_with('-') {
                if tok == "--" {
                    wrapper_accepts_flags = false;
                } else {
                    skip_value = !tok.contains('=') && wrapper_flag_takes_value(w, &tok);
                }
                continue;
            }
            if skip_positional > 0 {
                // `timeout DURATION cmd`
                skip_positional -= 1;
                continue;
            }
        }
        let verb = match tok.as_str() {
            "[" | "[[" => "test".to_string(),
            "." => "source".to_string(),
            ":" => ":".to_string(),
            "command" | "exec" | "builtin" => tok.clone(),
            _ => clean_verb(&tok).unwrap_or_else(|| "cmd".to_string()),
        };
        if !is_command_wrapper(&verb) {
            return Some(verb);
        }
        skip_positional = u8::from(verb == "timeout");
        wrapper_accepts_flags = true;
        if outer_wrapper.is_none() && is_known_op_verb(&verb) {
            outer_wrapper = Some(verb.clone());
        }
        wrapper = Some(verb);
    }
    outer_wrapper
}

pub fn hash_op_sig(project: &str, cmd: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in project
        .as_bytes()
        .iter()
        .chain(std::iter::once(&0u8))
        .chain(cmd.trim().as_bytes())
    {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Returns the command verb of the final non-empty command segment in `cmd`, looking through
/// wrappers and skipping comment-only / keyword-only trailing segments (`[` and `[[` report as `test`).
fn last_command_verb(cmd: &str) -> Option<String> {
    split_unquoted_commands(cmd)
        .iter()
        .rev()
        .find_map(|seg| segment_primary_verb(seg))
}

/// Classifies whether a command result is an actual execution failure.
///
/// For POSIX search/compare/predicate commands (`rg`, `grep`, `diff`, `test`, `[`), exit code `1`
/// with empty stderr is a normal non-match/differ/false result (exit `>= 2` or stderr is an error).
pub(crate) fn is_command_failure(cmd: &str, out: &RunOutput) -> bool {
    if out.timed_out {
        return true;
    }
    if out.exit_code == 0 {
        return false;
    }
    if out.exit_code == 1
        && out.stderr.trim().is_empty()
        && matches!(
            last_command_verb(cmd).as_deref(),
            Some("rg" | "grep" | "diff" | "test" | "[")
        )
    {
        return false;
    }
    true
}

pub fn build_run_event(
    client: &str,
    tool: &str,
    cmd: &str,
    cwd: Option<&str>,
    out: &RunOutput,
    formatted: &FormattedOutput,
) -> MetricEvent {
    let project = sanitize_project(cwd);
    let ops = extract_primary_ops(cmd);
    let op_sig = hash_op_sig(&project, cmd);
    let web_raw_b = out.web_raw_bytes as u64;
    let sent_b = formatted.sent_bytes as u64;
    let effective_raw_b = (formatted.raw_bytes as u64).max(web_raw_b).max(sent_b);
    let web_hits = out.web_hits.max(usize::from(out.web_tag.is_some())) as u32;
    let slowest_op = select_primary_op(&ops, out.used_external);
    MetricEvent {
        v: SCHEMA_VERSION,
        ts: now_unix_ms(),
        client: normalize_client(client),
        project,
        tool: tool.to_string(),
        ops,
        op_sig,
        jobs: 1,
        builtin: u32::from(!out.used_external),
        external: u32::from(out.used_external),
        failed: u32::from(is_command_failure(cmd, out)),
        timed_out: u32::from(out.timed_out),
        reaped: out.reaped_helpers as u32,
        dag: false,
        web_hits,
        web_cached: out.web_cached_hits as u32,
        effective_raw_b,
        web_raw_b,
        sent_b,
        spilled: formatted.spilled,
        host_spill_risk: is_host_spill_risk(client, sent_b),
        ms: out.elapsed_ms as u64,
        slowest_ms: out.elapsed_ms as u64,
        slowest_op,
    }
}

pub fn build_batch_event(
    client: &str,
    tool: &str,
    jobs: &[BatchJob],
    batch: &BatchOutput,
    formatted: &FormattedOutput,
) -> MetricEvent {
    let default_cwd = jobs.iter().find_map(|j| j.cwd.as_deref());
    let project = sanitize_project(default_cwd);
    let dag = jobs
        .iter()
        .any(|j| !j.after.is_empty() || !j.after_any.is_empty());

    let mut ops = Vec::new();
    let mut seen_ops = HashSet::new();
    let mut builtin = 0u32;
    let mut external = 0u32;
    let mut failed = 0u32;
    let mut timed_out = 0u32;
    let mut reaped = 0u32;
    let mut web_hits = 0u32;
    let mut web_cached = 0u32;
    let mut web_raw_b = 0u64;
    let mut per_job_raw_sum = 0u64;
    let mut slowest_ms = 0u64;
    let mut slowest_op: Option<String> = None;
    let mut first_fail_sig_src: Option<(String, &str)> = None;

    for (job, res) in jobs.iter().zip(batch.results.iter()) {
        let job_ops = extract_primary_ops(&job.cmd);
        for op in &job_ops {
            if seen_ops.insert(op.clone()) && ops.len() < 4 {
                ops.push(op.clone());
            }
        }
        match res {
            Ok(o) => {
                if o.used_external {
                    external += 1;
                } else {
                    builtin += 1;
                }
                let is_fail = is_command_failure(&job.cmd, o);
                if is_fail {
                    failed += 1;
                    if first_fail_sig_src.is_none() {
                        let jp = sanitize_project(job.cwd.as_deref().or(default_cwd));
                        first_fail_sig_src = Some((jp, job.cmd.as_str()));
                    }
                }
                if o.timed_out {
                    timed_out += 1;
                }
                reaped += o.reaped_helpers as u32;
                let j_web_hits = o.web_hits.max(usize::from(o.web_tag.is_some())) as u32;
                web_hits += j_web_hits;
                web_cached += o.web_cached_hits as u32;
                let j_web_raw = o.web_raw_bytes as u64;
                web_raw_b += j_web_raw;
                let j_out_len = (o.stdout.len() + o.stderr.len()) as u64;
                per_job_raw_sum += j_out_len.max(j_web_raw);
                let j_ms = o.elapsed_ms as u64;
                if j_ms >= slowest_ms {
                    slowest_ms = j_ms;
                    slowest_op = select_primary_op(&job_ops, o.used_external).or(slowest_op);
                }
            }
            Err(_) => {
                failed += 1;
                if first_fail_sig_src.is_none() {
                    let jp = sanitize_project(job.cwd.as_deref().or(default_cwd));
                    first_fail_sig_src = Some((jp, job.cmd.as_str()));
                }
            }
        }
    }

    let op_sig = match first_fail_sig_src {
        Some((ref fp, cmd)) => hash_op_sig(fp, cmd),
        None => {
            let joined: String = jobs.iter().map(|j| j.cmd.trim()).collect::<Vec<_>>().join(";");
            hash_op_sig(&project, &joined)
        }
    };

    let sent_b = formatted.sent_bytes as u64;
    let effective_raw_b = per_job_raw_sum
        .max(formatted.raw_bytes as u64)
        .max(sent_b);

    MetricEvent {
        v: SCHEMA_VERSION,
        ts: now_unix_ms(),
        client: normalize_client(client),
        project,
        tool: tool.to_string(),
        ops,
        op_sig,
        jobs: jobs.len() as u32,
        builtin,
        external,
        failed,
        timed_out,
        reaped,
        dag,
        web_hits,
        web_cached,
        effective_raw_b,
        web_raw_b,
        sent_b,
        spilled: formatted.spilled,
        host_spill_risk: is_host_spill_risk(client, sent_b),
        ms: batch.total_elapsed_ms as u64,
        slowest_ms,
        slowest_op,
    }
}

pub fn build_session_event(
    client: &str,
    action: &str,
    cwd: Option<&str>,
    elapsed_ms: u64,
    sent_b: u64,
    failed: bool,
) -> MetricEvent {
    let project = sanitize_project(cwd);
    let act_clean: String = action
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(12)
        .collect();
    let op = format!("session:{act_clean}");
    let op_sig = hash_op_sig(&project, &op);
    MetricEvent {
        v: SCHEMA_VERSION,
        ts: now_unix_ms(),
        client: normalize_client(client),
        project,
        tool: "session".to_string(),
        ops: vec![op.clone()],
        op_sig,
        jobs: 0,
        builtin: 0,
        external: 0,
        failed: u32::from(failed),
        timed_out: 0,
        reaped: 0,
        dag: false,
        web_hits: 0,
        web_cached: 0,
        effective_raw_b: sent_b,
        web_raw_b: 0,
        sent_b,
        spilled: false,
        host_spill_risk: is_host_spill_risk(client, sent_b),
        ms: elapsed_ms,
        slowest_ms: elapsed_ms,
        slowest_op: Some(op),
    }
}

#[cfg(test)]
pub fn aggregate(
    events: &[MetricEvent],
    window: TimeWindow,
    client_filter: Option<&str>,
    project_filter: Option<&str>,
    agents: Vec<AgentStatus>,
    now_ms: u64,
) -> DashboardSnapshot {
    aggregate_with_alerts_since(events, window, client_filter, project_filter, agents, now_ms, 0)
}

#[cfg(test)]
pub fn aggregate_with_alerts_since(
    events: &[MetricEvent],
    window: TimeWindow,
    client_filter: Option<&str>,
    project_filter: Option<&str>,
    agents: Vec<AgentStatus>,
    now_ms: u64,
    alerts_since_ms: u64,
) -> DashboardSnapshot {
    aggregate_with_date_range(
        events,
        window,
        DateRange::default(),
        client_filter,
        project_filter,
        agents,
        now_ms,
        alerts_since_ms,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn aggregate_with_date_range(
    events: &[MetricEvent],
    window: TimeWindow,
    date_range: DateRange,
    client_filter: Option<&str>,
    project_filter: Option<&str>,
    agents: Vec<AgentStatus>,
    now_ms: u64,
    alerts_since_ms: u64,
) -> DashboardSnapshot {
    let cutoff = match window {
        TimeWindow::H24 => now_ms.saturating_sub(24 * 60 * 60 * 1_000),
        TimeWindow::D7 => now_ms.saturating_sub(7 * 24 * 60 * 60 * 1_000),
        TimeWindow::All => 0,
    };
    let range_bounds = date_range.bounds_ms();

    let c_filter = client_filter
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(normalize_client);
    let p_filter = project_filter
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(ToOwned::to_owned);

    let in_window: Vec<&MetricEvent> = events
        .iter()
        .filter(|e| {
            if !date_range.is_empty() {
                let after_from = range_bounds.0.is_none_or(|s| e.ts >= s);
                let before_to = range_bounds.1.is_none_or(|end| e.ts <= end);
                after_from && before_to
            } else {
                window == TimeWindow::All || e.ts >= cutoff
            }
        })
        .collect();

    let mut client_set: HashSet<String> = HashSet::new();
    for a in &agents {
        if a.detected || a.configured {
            client_set.insert(a.id.to_string());
        }
    }
    let mut project_set: HashSet<String> = HashSet::new();
    for e in &in_window {
        client_set.insert(e.client.clone());
        project_set.insert(e.project.clone());
    }
    let mut available_clients: Vec<String> = client_set.into_iter().collect();
    available_clients.sort();
    let mut available_projects: Vec<String> = project_set.into_iter().collect();
    available_projects.sort();

    let filtered: Vec<&MetricEvent> = in_window
        .iter()
        .copied()
        .filter(|e| c_filter.as_ref().is_none_or(|c| &e.client == c))
        .filter(|e| p_filter.as_ref().is_none_or(|p| &e.project == p))
        .collect();

    let mut totals = MeasuredTotals::default();
    let mut latencies: Vec<u64> = Vec::with_capacity(filtered.len());
    let mut batch_jobs_sum = 0u64;
    let mut latest_ts = 0u64;

    for e in &filtered {
        totals.events += 1;
        totals.commands += e.jobs as u64;
        if e.tool == "batch" {
            totals.batches += 1;
            batch_jobs_sum += e.jobs as u64;
            if e.dag {
                totals.dag_batches += 1;
            }
        }
        if e.jobs > 1 {
            totals.turns_avoided += (e.jobs - 1) as u64;
        }
        totals.builtin_jobs += e.builtin as u64;
        totals.external_jobs += e.external as u64;
        totals.failed_jobs += e.failed as u64;
        totals.timed_out_jobs += e.timed_out as u64;
        totals.reaped_helpers += e.reaped as u64;
        totals.web_hits += e.web_hits as u64;
        totals.web_cached += e.web_cached as u64;
        totals.effective_raw_b += e.effective_raw_b;
        totals.web_raw_b += e.web_raw_b;
        totals.sent_b += e.sent_b;

        let ev_saved = e.effective_raw_b.saturating_sub(e.sent_b);
        totals.bytes_saved += ev_saved;
        let ev_web_trimmed = if ev_saved == 0 || e.web_raw_b == 0 {
            0
        } else if e.effective_raw_b <= e.web_raw_b {
            ev_saved
        } else {
            ((ev_saved as u128 * e.web_raw_b as u128) / e.effective_raw_b as u128) as u64
        }
        .min(ev_saved);
        totals.web_trimmed_b += ev_web_trimmed;
        totals.shell_trimmed_b += ev_saved.saturating_sub(ev_web_trimmed);

        totals.total_exec_ms += e.ms;
        if e.spilled {
            totals.spills += 1;
        }
        if e.host_spill_risk {
            totals.host_spill_risks += 1;
        }
        latencies.push(e.ms);
        latest_ts = latest_ts.max(e.ts);
    }

    if totals.batches > 0 {
        totals.avg_batch_size = batch_jobs_sum as f64 / totals.batches as f64;
    }
    let total_mode_jobs = totals.builtin_jobs + totals.external_jobs;
    if total_mode_jobs > 0 {
        totals.builtin_pct = (totals.builtin_jobs as f64 * 100.0) / total_mode_jobs as f64;
    }
    if totals.sent_b > 0 {
        totals.compression_ratio = (totals.effective_raw_b as f64 / totals.sent_b as f64).max(1.0);
    } else {
        totals.compression_ratio = 1.0;
    }
    totals.est_tokens_saved =
        ((totals.bytes_saved as f64) / DEFAULT_SAVINGS_CONFIG.bytes_per_token.max(1.0)).round() as u64;

    if !latencies.is_empty() {
        latencies.sort_unstable();
        totals.median_ms = latencies[latencies.len() / 2];
        let p95_idx = (latencies.len() * 95)
            .div_ceil(100)
            .saturating_sub(1)
            .min(latencies.len() - 1);
        totals.p95_ms = latencies[p95_idx].max(totals.median_ms);
    }

    // Rolling or date-range time buckets
    let buckets = build_buckets(&filtered, window, date_range, range_bounds, now_ms);

    // Per-client comparison rows (merged with install.rs status)
    #[derive(Default)]
    struct ClientAcc {
        last_seen: Option<u64>,
        events: u64,
        commands: u64,
        turns_avoided: u64,
        bytes_saved: u64,
        ms_sum: u64,
        failed: u64,
    }
    let mut client_map: HashMap<String, ClientAcc> = HashMap::new();
    for e in &filtered {
        let ent = client_map.entry(e.client.clone()).or_default();
        ent.events += 1;
        ent.commands += e.jobs as u64;
        if e.jobs > 1 {
            ent.turns_avoided += (e.jobs - 1) as u64;
        }
        ent.bytes_saved += e.effective_raw_b.saturating_sub(e.sent_b);
        ent.ms_sum += e.ms;
        ent.failed += e.failed as u64;
        ent.last_seen = Some(ent.last_seen.map_or(e.ts, |prev| prev.max(e.ts)));
    }
    let agent_lookup: HashMap<&str, &AgentStatus> =
        agents.iter().map(|a| (a.id, a)).collect();

    let mut all_row_ids: HashSet<String> = client_map.keys().cloned().collect();
    for a in &agents {
        if a.detected || a.configured {
            all_row_ids.insert(a.id.to_string());
        }
    }
    let mut by_client: Vec<ClientRow> = all_row_ids
        .into_iter()
        .map(|id| {
            let acc = client_map.remove(&id).unwrap_or_default();
            let agent = agent_lookup.get(id.as_str()).copied();
            ClientRow {
                name: agent
                    .map(|a| a.name.to_string())
                    .unwrap_or_else(|| client_display_name(&id)),
                id,
                detected: agent.is_some_and(|a| a.detected),
                configured: agent.is_some_and(|a| a.configured),
                last_seen_ms: acc.last_seen,
                events: acc.events,
                commands: acc.commands,
                turns_avoided: acc.turns_avoided,
                bytes_saved: acc.bytes_saved,
                avg_ms: acc.ms_sum.checked_div(acc.events).unwrap_or(0),
                failed: acc.failed,
            }
        })
        .collect();
    by_client.sort_by(|a, b| {
        b.bytes_saved
            .cmp(&a.bytes_saved)
            .then_with(|| b.commands.cmp(&a.commands))
            .then_with(|| b.configured.cmp(&a.configured))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Per-project rows (top 12)
    #[derive(Default)]
    struct ProjAcc {
        events: u64,
        commands: u64,
        bytes_saved: u64,
        raw_b: u64,
        sent_b: u64,
        failed: u64,
        total_jobs: u64,
        ms_sum: u64,
    }
    let mut proj_map: HashMap<String, ProjAcc> = HashMap::new();
    for e in &filtered {
        let ent = proj_map.entry(e.project.clone()).or_default();
        ent.events += 1;
        ent.commands += e.jobs as u64;
        ent.bytes_saved += e.effective_raw_b.saturating_sub(e.sent_b);
        ent.raw_b += e.effective_raw_b;
        ent.sent_b += e.sent_b;
        ent.failed += e.failed as u64;
        ent.total_jobs += (e.builtin + e.external).max(e.jobs) as u64;
        ent.ms_sum += e.ms;
    }
    let mut by_project: Vec<ProjectRow> = proj_map
        .into_iter()
        .map(|(project, acc)| ProjectRow {
            project,
            events: acc.events,
            commands: acc.commands,
            bytes_saved: acc.bytes_saved,
            effective_raw_b: acc.raw_b,
            sent_b: acc.sent_b,
            fail_pct: if acc.total_jobs > 0 {
                (acc.failed as f64 * 100.0) / acc.total_jobs as f64
            } else {
                0.0
            },
            avg_ms: acc.ms_sum.checked_div(acc.events).unwrap_or(0),
        })
        .collect();
    by_project.sort_by(|a, b| {
        b.commands
            .cmp(&a.commands)
            .then_with(|| b.bytes_saved.cmp(&a.bytes_saved))
            .then_with(|| a.project.cmp(&b.project))
    });
    by_project.truncate(12);

    let alert_filtered: Vec<&MetricEvent> = if alerts_since_ms > 0 {
        filtered
            .iter()
            .copied()
            .filter(|e| e.ts > alerts_since_ms)
            .collect()
    } else {
        filtered.clone()
    };
    let (alert_builtin_jobs, alert_external_jobs) = if alerts_since_ms > 0 {
        alert_filtered.iter().fold((0u64, 0u64), |(b, x), e| {
            (b + e.builtin as u64, x + e.external as u64)
        })
    } else {
        (totals.builtin_jobs, totals.external_jobs)
    };
    let alerts = detect_alerts(
        events,
        &alert_filtered,
        alert_builtin_jobs,
        alert_external_jobs,
        &agents,
        c_filter.is_some() || p_filter.is_some(),
        alerts_since_ms > 0,
    );

    let mut recent: Vec<MetricEvent> = filtered.iter().copied().cloned().collect();
    recent.sort_by_key(|a| std::cmp::Reverse(a.ts));
    recent.truncate(50);

    DashboardSnapshot {
        window: if date_range.is_empty() {
            window.label()
        } else {
            "custom"
        },
        from_date: date_range.from.map(|d| d.to_string()),
        to_date: date_range.to.map(|d| d.to_string()),
        now_ms,
        client_filter: c_filter,
        project_filter: p_filter,
        total_ledger_events: events.len() as u64,
        filtered_events: filtered.len() as u64,
        latest_ts,
        available_clients,
        available_projects,
        totals,
        savings_config: DEFAULT_SAVINGS_CONFIG,
        buckets,
        agents,
        by_client,
        by_project,
        alerts,
        recent,
    }
}

fn build_buckets(
    events: &[&MetricEvent],
    window: TimeWindow,
    date_range: DateRange,
    range_bounds: (Option<u64>, Option<u64>),
    now_ms: u64,
) -> Vec<TimeBucket> {
    let hour = 60 * 60 * 1_000u64;
    let day = 24 * hour;
    let (count, span_ms, start_ms, end_ms) = if !date_range.is_empty() {
        let range_start = range_bounds
            .0
            .unwrap_or_else(|| events.iter().map(|e| e.ts).min().unwrap_or(now_ms));
        let range_end = range_bounds
            .1
            .unwrap_or(now_ms)
            .max(range_start.saturating_add(1));
        let total_span = range_end.saturating_sub(range_start).saturating_add(1);
        if matches!((date_range.from, date_range.to), (Some(f), Some(t)) if f == t) {
            (24usize, total_span.div_ceil(24).max(1), range_start, range_end)
        } else {
            let days = total_span.div_ceil(day) as usize;
            let n = if days <= 31 { days.max(2) } else { 14 };
            let step = total_span.div_ceil(n as u64).max(1);
            (n, step, range_start, range_end)
        }
    } else {
        match window {
            TimeWindow::H24 => (24usize, hour, now_ms.saturating_sub(24 * hour), now_ms),
            TimeWindow::D7 => (7usize, day, now_ms.saturating_sub(7 * day), now_ms),
            TimeWindow::All => {
                let min_ts = events.iter().map(|e| e.ts).min().unwrap_or(now_ms);
                let total_span = now_ms.saturating_sub(min_ts).max(day);
                let n = 14usize;
                let step = total_span.div_ceil(n as u64).max(1);
                (n, step, now_ms.saturating_sub(step * n as u64), now_ms)
            }
        }
    };

    let mut buckets: Vec<TimeBucket> = (0..count)
        .map(|i| {
            let s = start_ms + (i as u64) * span_ms;
            let e = if i + 1 == count {
                end_ms.max(s + span_ms)
            } else {
                s + span_ms
            };
            TimeBucket {
                start_ms: s,
                end_ms: e,
                events: 0,
                commands: 0,
                turns_avoided: 0,
                bytes_saved: 0,
                sent_b: 0,
                spills: 0,
                failures: 0,
            }
        })
        .collect();

    for ev in events {
        if ev.ts < start_ms {
            continue;
        }
        let idx = (((ev.ts - start_ms) / span_ms.max(1)) as usize).min(count - 1);
        let b = &mut buckets[idx];
        b.events += 1;
        b.commands += ev.jobs as u64;
        if ev.jobs > 1 {
            b.turns_avoided += (ev.jobs - 1) as u64;
        }
        b.bytes_saved += ev.effective_raw_b.saturating_sub(ev.sent_b);
        b.sent_b += ev.sent_b;
        if ev.spilled || ev.host_spill_risk {
            b.spills += 1;
        }
        b.failures += ev.failed as u64;
    }
    buckets
}

fn detect_alerts(
    all_events: &[MetricEvent],
    filtered: &[&MetricEvent],
    builtin_jobs: u64,
    external_jobs: u64,
    agents: &[AgentStatus],
    has_active_filter: bool,
    alerts_cleared: bool,
) -> Vec<DiagnosticAlert> {
    let mut alerts = Vec::new();

    // 1. Failing command retry loops (>= 3 identical failing op_sig within 5 minutes),
    //    sorted most-recent first and capped so historical retries never drown out other alerts.
    const MAX_FAILURE_LOOP_ALERTS: usize = 5;
    let mut fail_groups: HashMap<&str, Vec<&MetricEvent>> = HashMap::new();
    for e in filtered {
        if e.failed > 0 && !e.op_sig.is_empty() {
            fail_groups.entry(&e.op_sig).or_default().push(e);
        }
    }
    let mut loop_candidates: Vec<(u64, usize, usize, String, DiagnosticAlert)> = Vec::new();
    let mut seen_loop_sigs: HashSet<String> = HashSet::new();
    for (sig, mut list) in fail_groups {
        if list.len() < 3 {
            continue;
        }
        list.sort_by_key(|e| e.ts);
        let mut left = 0usize;
        let mut best_streak = 0usize;
        let mut best_sample = list[0];
        for right in 0..list.len() {
            while list[right].ts.saturating_sub(list[left].ts) > LOOP_WINDOW_MS {
                left += 1;
            }
            let streak = right - left + 1;
            if streak >= best_streak {
                best_streak = streak;
                best_sample = list[right];
            }
        }
        if best_streak >= 3 && seen_loop_sigs.insert(sig.to_string()) {
            let latest_ts = list.last().map(|e| e.ts).unwrap_or(best_sample.ts);
            let total = list.len();
            let verbs = if best_sample.ops.is_empty() {
                "command".to_string()
            } else {
                let substantive: Vec<&str> = best_sample
                    .ops
                    .iter()
                    .map(String::as_str)
                    .filter(|op| !is_shell_preamble_op(op))
                    .collect();
                if substantive.is_empty() {
                    best_sample.ops.join(", ")
                } else {
                    substantive.join(", ")
                }
            };
            let sig_short = &sig[..sig.len().min(6)];
            let mut params = serde_json::Map::new();
            params.insert("streak".to_string(), serde_json::json!(best_streak));
            params.insert("total".to_string(), serde_json::json!(total));
            params.insert("verbs".to_string(), serde_json::json!(verbs));
            params.insert("client".to_string(), serde_json::json!(best_sample.client));
            params.insert("project".to_string(), serde_json::json!(best_sample.project));
            params.insert("sig".to_string(), serde_json::json!(sig_short));
            let client_disp = client_display_name(&best_sample.client);
            let detail = if total > best_streak {
                format!(
                    "{client_disp} failed {best_streak}x in 5m ({total}x total) running `{verbs}` in {} (sig {sig_short}).",
                    best_sample.project,
                )
            } else {
                format!(
                    "{client_disp} failed {best_streak}x in 5m running `{verbs}` in {} (sig {sig_short}).",
                    best_sample.project,
                )
            };
            loop_candidates.push((
                latest_ts,
                best_streak,
                total,
                sig.to_string(),
                DiagnosticAlert {
                    severity: "error",
                    kind: "failure_loop",
                    title: format!("Repeat failure loop ({best_streak}x in 5m)"),
                    detail,
                    client: Some(best_sample.client.clone()),
                    project: Some(best_sample.project.clone()),
                    params,
                },
            ));
        }
    }
    loop_candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    for (_, _, _, _, alert) in loop_candidates.into_iter().take(MAX_FAILURE_LOOP_ALERTS) {
        alerts.push(alert);
    }

    // 2. Host inline spill risks (>10,000 B for Antigravity; >16,384 B run cap for other hosts)
    let agy_risks: Vec<&MetricEvent> = filtered
        .iter()
        .copied()
        .filter(|e| e.host_spill_risk && e.client == "antigravity")
        .collect();
    if !agy_risks.is_empty() {
        alerts.push(build_host_spill_alert(&agy_risks, true));
    }

    let other_risks: Vec<&MetricEvent> = filtered
        .iter()
        .copied()
        .filter(|e| e.host_spill_risk && e.client != "antigravity")
        .collect();
    if !other_risks.is_empty() {
        alerts.push(build_host_spill_alert(&other_risks, false));
    }

    // 3. External fallback drag (>35% external spawns with >= 10 commands)
    let total_mode = builtin_jobs + external_jobs;
    if total_mode >= 10 && external_jobs * 100 / total_mode > 35 {
        let mut ext_ops: HashMap<&str, u64> = HashMap::new();
        for e in filtered {
            if e.external > 0 {
                let op = match e.slowest_op.as_deref() {
                    Some(op) if !is_shell_preamble_op(op) && !is_in_process_builtin_op(op) => {
                        Some(op)
                    }
                    // A batch's `ops` merge every job, so re-picking from them would charge the
                    // slowest (in-process) job's time to a different job: leave it uncounted.
                    _ if e.jobs > 1 => None,
                    // Single command (incl. legacy records whose slowest_op is a preamble verb).
                    slowest => select_primary_op_ref(&e.ops, true).or(slowest),
                };
                if let Some(op) = op {
                    *ext_ops.entry(op).or_insert(0) += e.slowest_ms.max(1);
                }
            }
        }
        let top_ext = ext_ops
            .into_iter()
            .max_by_key(|(_, ms)| *ms)
            .map(|(op, _)| op.to_string())
            .unwrap_or_else(|| "external tools".to_string());
        let ext_pct = (external_jobs * 100) / total_mode;
        let mut params = serde_json::Map::new();
        params.insert("pct".to_string(), serde_json::json!(ext_pct));
        params.insert("external".to_string(), serde_json::json!(external_jobs));
        params.insert("top_op".to_string(), serde_json::json!(top_ext));
        alerts.push(DiagnosticAlert {
            severity: "warn",
            kind: "external_drag",
            title: format!("High external process ratio ({ext_pct}%)"),
            detail: format!(
                "{} external spawns (heaviest: `{top_ext}`). Swap simple searches/reads to built-ins (`rg`, `fd`, `awk`, `jq`, `slice`) where possible.",
                external_jobs
            ),
            client: None,
            project: None,
            params,
        });
    }

    // 4. Configured-but-idle agents (never observed in history, unless user cleared alerts)
    if !has_active_filter && !alerts_cleared {
        let seen_clients: HashSet<&str> = all_events.iter().map(|e| e.client.as_str()).collect();
        for a in agents {
            if a.configured && !seen_clients.contains(a.id) {
                let mut params = serde_json::Map::new();
                params.insert("name".to_string(), serde_json::json!(a.name));
                alerts.push(DiagnosticAlert {
                    severity: "info",
                    kind: "configured_idle",
                    title: format!("{} configured — awaiting first call", a.name),
                    detail: "MCP config detected, zero calls recorded yet. Reload MCP or restart that client if you expected live traffic.".to_string(),
                    client: Some(a.id.to_string()),
                    project: None,
                    params,
                });
            }
        }
    }

    alerts
}

pub fn fmt_bytes(b: u64) -> String {
    if b < 1_024 {
        format!("{b} B")
    } else if b < 1_024 * 1_024 {
        format!("{:.1} KB", b as f64 / 1_024.0)
    } else if b < 1_024 * 1_024 * 1_024 {
        format!("{:.2} MB", b as f64 / (1_024.0 * 1_024.0))
    } else {
        format!("{:.2} GB", b as f64 / (1_024.0 * 1_024.0 * 1_024.0))
    }
}

fn build_host_spill_alert(risks: &[&MetricEvent], is_antigravity: bool) -> DiagnosticAlert {
    let sample = risks.iter().copied().max_by_key(|e| e.sent_b).unwrap();
    let count = risks.len();
    let mut op_stats: HashMap<&str, (u64, u64)> = HashMap::new();
    let mut distinct_clients: Vec<&str> = Vec::new();
    for ev in risks {
        if !is_antigravity && !distinct_clients.contains(&ev.client.as_str()) {
            distinct_clients.push(ev.client.as_str());
        }
        let has_substantive = ev.ops.iter().any(|op| !is_shell_preamble_op(op));
        let mut recorded_any = false;
        for op in &ev.ops {
            if has_substantive && is_shell_preamble_op(op) {
                continue;
            }
            let entry = op_stats.entry(op.as_str()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.max(ev.sent_b);
            recorded_any = true;
        }
        if !recorded_any {
            let fallback_op = ev.slowest_op.as_deref().unwrap_or(ev.tool.as_str());
            let entry = op_stats.entry(fallback_op).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.max(ev.sent_b);
        }
    }

    let mut ranked_ops: Vec<(&str, u64, u64)> = op_stats
        .into_iter()
        .map(|(op, (cnt, max_b))| (op, cnt, max_b))
        .collect();
    ranked_ops.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(b.0))
    });
    ranked_ops.truncate(3);

    let top_op = ranked_ops
        .first()
        .map(|(op, _, _)| (*op).to_string())
        .unwrap_or_else(|| "mcp".to_string());
    let top_ops_fmt = if ranked_ops.is_empty() {
        top_op.clone()
    } else {
        ranked_ops
            .iter()
            .map(|(op, _, max_b)| format!("{op} ({})", fmt_bytes(*max_b)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let top_ops_json: Vec<serde_json::Value> = ranked_ops
        .iter()
        .map(|(op, cnt, max_b)| {
            serde_json::json!({
                "op": op,
                "count": cnt,
                "max_bytes": max_b,
            })
        })
        .collect();

    let cutoff_bytes = if is_antigravity {
        AGY_SPILL_CUTOFF_BYTES
    } else {
        DEFAULT_HOST_SPILL_CUTOFF_BYTES
    };
    let max_fmt = fmt_bytes(sample.sent_b);

    let mut params = serde_json::Map::new();
    params.insert("count".to_string(), serde_json::json!(count));
    params.insert("max_bytes".to_string(), serde_json::json!(sample.sent_b));
    params.insert("max_fmt".to_string(), serde_json::json!(max_fmt));
    params.insert("cutoff_bytes".to_string(), serde_json::json!(cutoff_bytes));
    params.insert("antigravity".to_string(), serde_json::json!(is_antigravity));
    params.insert("project".to_string(), serde_json::json!(sample.project));
    params.insert("top_op".to_string(), serde_json::json!(top_op));
    params.insert("top_ops".to_string(), serde_json::Value::Array(top_ops_json));
    params.insert("top_ops_fmt".to_string(), serde_json::json!(top_ops_fmt));
    if !is_antigravity {
        params.insert("client".to_string(), serde_json::json!(sample.client));
        params.insert("clients".to_string(), serde_json::json!(distinct_clients));
    }

    if is_antigravity {
        DiagnosticAlert {
            severity: "warn",
            kind: "host_spill_risk",
            title: format!("Antigravity >10 KB spill risk ({count}x)"),
            detail: format!(
                "Output exceeded 10,000 B (up to {} in {}; ops: {}). Use `run_batch` (8.8 KB cap) or `--query`/`--lines` to avoid host file spills.",
                max_fmt, sample.project, top_ops_fmt
            ),
            client: Some("antigravity".to_string()),
            project: Some(sample.project.clone()),
            params,
        }
    } else {
        let client_opt = if distinct_clients.len() == 1 {
            Some(sample.client.clone())
        } else {
            None
        };
        DiagnosticAlert {
            severity: "warn",
            kind: "host_spill_risk",
            title: format!("Large >16 KB payloads ({count}x)"),
            detail: format!(
                "Output exceeded 16 KB (up to {} in {}, {}; ops: {}). Pass `compact: true`, tighter `max_output_bytes`, or narrow with `outline --match`, `slice`, or `fetch --query`.",
                max_fmt,
                sample.project,
                client_display_name(&sample.client),
                top_ops_fmt
            ),
            client: client_opt,
            project: Some(sample.project.clone()),
            params,
        }
    }
}

pub fn format_stats_cli(snap: &DashboardSnapshot) -> String {
    let mut out = String::new();
    let window_label = match (&snap.from_date, &snap.to_date) {
        (Some(f), Some(t)) if f == t => f.clone(),
        (Some(f), Some(t)) => format!("{f}..{t}"),
        (Some(f), None) => format!("{f}.."),
        (None, Some(t)) => format!("..{t}"),
        (None, None) => snap.window.to_string(),
    };
    out.push_str(&format!(
        "fastsh stats ({window_label}) — MEASURED ledger + config check\n"
    ));
    out.push_str("====================================================\n");

    if snap.filtered_events == 0 {
        out.push_str("No recorded fastsh events yet in this window.\n");
        out.push_str(&format!("Ledger path: {}\n\n", metrics_path().display()));
    } else {
        let t = &snap.totals;
        out.push_str(&format!(
            "Context Trimmed [MEASURED]:  {} -> {} ({:.1}x smaller; {} saved, ~{} tok)\n",
            fmt_bytes(t.effective_raw_b),
            fmt_bytes(t.sent_b),
            t.compression_ratio,
            fmt_bytes(t.bytes_saved),
            t.est_tokens_saved
        ));
        out.push_str(&format!(
            "Turns Folded    [MEASURED]:  {} commands in {} batches ({} turns avoided, {:.1}x avg batch, {} DAG)\n",
            t.commands, t.batches, t.turns_avoided, t.avg_batch_size, t.dag_batches
        ));
        out.push_str(&format!(
            "Native Speed    [MEASURED]:  {:.0}% built-in ({} built-in / {} ext) · {}ms median / {}ms p95 · {} web hits ({} cached)\n",
            t.builtin_pct,
            t.builtin_jobs,
            t.external_jobs,
            t.median_ms,
            t.p95_ms,
            t.web_hits,
            t.web_cached
        ));
        if t.reaped_helpers > 0 || t.spills > 0 || t.host_spill_risks > 0 || t.failed_jobs > 0 {
            out.push_str(&format!(
                "Safety & Health [MEASURED]:  {} failed · {} reaped orphans · {} fastsh spills · {} oversized payloads\n",
                t.failed_jobs, t.reaped_helpers, t.spills, t.host_spill_risks
            ));
        }

        // Honest ESTIMATE line using shared SavingsConfig (matches `fastsh ui`)
        let cfg = &snap.savings_config;
        let (preset_id, rate) = cfg.effective_preset(&snap.agents, &snap.by_client);
        let est = cfg.estimate(t, Some(rate));
        let est_mins = est.time_sec / 60.0;
        let preset_label = cfg.preset_label(preset_id);
        out.push_str(&format!(
            "Savings         [ESTIMATED]: ~{:.1}m agent wait saved · ~${:.2} input-token spend ({} @ ${:.2}/M, {:.0}ms/spawn, {:.1}s/turn, {:.0}K tok/turn)\n",
            est_mins, est.money_usd, preset_label, est.rate_per_m, cfg.spawn_ms, cfg.turn_s, cfg.turn_k_tokens
        ));
    }

    if !snap.by_client.is_empty() {
        out.push_str("\nAgents:\n");
        for c in &snap.by_client {
            let cfg = if c.configured {
                "configured"
            } else if c.detected {
                "detected"
            } else {
                "unconfigured"
            };
            out.push_str(&format!(
                "  {:<15} {:<12} {:>5} cmds · {:>4} turns folded · {:>9} trimmed · {}ms avg\n",
                c.name,
                format!("[{cfg}]"),
                c.commands,
                c.turns_avoided,
                fmt_bytes(c.bytes_saved),
                c.avg_ms
            ));
        }
    }

    if !snap.by_project.is_empty() {
        out.push_str("\nTop Projects:\n");
        for p in snap.by_project.iter().take(5) {
            out.push_str(&format!(
                "  {:<22} {:>5} cmds · {:>9} trimmed · {:.0}% fail · {}ms avg\n",
                p.project,
                p.commands,
                fmt_bytes(p.bytes_saved),
                p.fail_pct,
                p.avg_ms
            ));
        }
    }

    if !snap.alerts.is_empty() {
        out.push_str("\nDiagnostics Alerts:\n");
        for a in &snap.alerts {
            out.push_str(&format!("  [{}] {}: {}\n", a.severity.to_ascii_uppercase(), a.title, a.detail));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_run_out(stdout: &str, used_ext: bool, exit_code: i32, web_raw: usize, cached: usize) -> RunOutput {
        RunOutput {
            stdout: stdout.to_string(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code,
            elapsed_ms: 8,
            elapsed_us: 8_000,
            used_builtin: !used_ext,
            used_external: used_ext,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: if web_raw > 0 { Some("web · cached".into()) } else { None },
            hint: None,
            source_ref: None,
            web_raw_bytes: web_raw,
            web_hits: usize::from(web_raw > 0),
            web_cached_hits: cached,
        }
    }

    #[test]
    fn bytes_funnel_no_double_count_for_web_and_shell() {
        // Fetch downloads 146_000 B HTML, distills to 2_400 B body, MCP sends 2_420 B
        let out = mk_run_out(&"a".repeat(2_400), false, 0, 146_000, 1);
        let fmt = FormattedOutput {
            text: "a".repeat(2_420),
            raw_bytes: 2_420,
            sent_bytes: 2_420,
            spilled: false,
        };
        let ev = build_run_event("antigravity", "run", "fetch https://secret.example.com/private?token=abc", Some("C:\\my\\repos\\fastsh"), &out, &fmt);
        assert_eq!(ev.web_raw_b, 146_000);
        assert_eq!(ev.effective_raw_b, 146_000, "must not add web_raw_b + raw_bytes");
        assert_eq!(ev.sent_b, 2_420);
        assert_eq!(ev.web_hits, 1);
        assert_eq!(ev.web_cached, 1);

        let snap = aggregate(&[ev], TimeWindow::H24, None, None, Vec::new(), now_unix_ms());
        assert_eq!(snap.totals.bytes_saved, 146_000 - 2_420);
        assert_eq!(snap.totals.web_trimmed_b, 146_000 - 2_420);
        assert_eq!(snap.totals.shell_trimmed_b, 0);
    }

    #[test]
    fn privacy_scrub_strips_full_paths_and_raw_command_args() {
        let project = sanitize_project(Some(r"C:\Users\AliceSecret\repos\my_app\"));
        assert_eq!(project, "my_app");
        assert!(!project.contains("AliceSecret"));
        assert!(!project.contains("Users"));

        let ops = extract_primary_ops(
            "API_KEY=sk-secret123 rg.exe --hidden 'Bearer tok_xyz' C:\\Users\\AliceSecret\\env | head -n 20 && cargo.exe test",
        );
        assert_eq!(ops, vec!["rg", "head", "cargo"]);

        let sig = hash_op_sig(&project, "cat /Users/AliceSecret/.npmrc");
        assert_eq!(sig.len(), 16);
        assert!(!sig.contains("AliceSecret"));
        assert!(!sig.contains("npmrc"));

        let out = mk_run_out("ok\n", false, 0, 0, 0);
        let fmt = FormattedOutput {
            text: "ok\n".into(),
            raw_bytes: 3,
            sent_bytes: 3,
            spilled: false,
        };
        let ev = build_run_event(
            "Antigravity",
            "run",
            "rg SECRET_TOKEN_XYZ C:\\Users\\AliceSecret\\secret.txt",
            Some(r"C:\Users\AliceSecret\work\secret-proj"),
            &out,
            &fmt,
        );
        let line = serde_json::to_string(&ev).unwrap();
        assert!(!line.contains("SECRET_TOKEN_XYZ"));
        assert!(!line.contains("AliceSecret"));
        assert!(!line.contains("secret.txt"));
        assert_eq!(ev.project, "secret-proj");
        assert_eq!(ev.ops, vec!["rg"]);
    }

    #[test]
    fn reader_skips_torn_or_corrupt_jsonl_lines() {
        let tmp = std::env::temp_dir().join(format!("fastsh-metrics-corrupt-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let out = mk_run_out("ok", false, 0, 0, 0);
        let fmt = FormattedOutput {
            text: "ok".into(),
            raw_bytes: 2,
            sent_bytes: 2,
            spilled: false,
        };
        let ev1 = build_run_event("cli", "cli", "echo ok", Some("F:\\repo\\demo"), &out, &fmt);
        let ev2 = build_run_event("claude-code", "run", "rg foo", Some("F:\\repo\\demo"), &out, &fmt);

        let content = format!(
            "{}\n{{\"v\":1,\"broken_torn_write\":\nnot json at all\n{}\n",
            serde_json::to_string(&ev1).unwrap(),
            serde_json::to_string(&ev2).unwrap()
        );
        fs::write(&tmp, content).unwrap();

        let parsed = read_events_from_path(&tmp);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].client, "cli");
        assert_eq!(parsed[1].client, "claude-code");

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn loop_detector_flags_three_identical_failures_within_five_minutes() {
        let base_ts = 1_700_000_000_000u64;
        let fail_out = mk_run_out("", true, 1, 0, 0);
        let ok_out = mk_run_out("ok", false, 0, 0, 0);
        let fmt_fail = FormattedOutput {
            text: "err".into(),
            raw_bytes: 3,
            sent_bytes: 3,
            spilled: false,
        };

        // Fail twice inside different batches + once in `run` with the exact same failing sub-command!
        let batch_jobs_1 = vec![
            BatchJob { id: None, cmd: "echo ok".into(), cwd: Some("F:\\w\\projA".into()), timeout_ms: None, after: vec![], after_any: vec![] },
            BatchJob { id: None, cmd: "cargo test --locked".into(), cwd: Some("F:\\w\\projA".into()), timeout_ms: None, after: vec![], after_any: vec![] },
        ];
        let mut e1 = build_batch_event(
            "antigravity",
            "batch",
            &batch_jobs_1,
            &BatchOutput { results: vec![Ok(ok_out.clone()), Ok(fail_out.clone())], total_elapsed_ms: 50 },
            &fmt_fail,
        );
        e1.ts = base_ts;

        let batch_jobs_2 = vec![
            BatchJob { id: None, cmd: "git status".into(), cwd: Some("F:\\w\\projA".into()), timeout_ms: None, after: vec![], after_any: vec![] },
            BatchJob { id: None, cmd: "cargo test --locked".into(), cwd: Some("F:\\w\\projA".into()), timeout_ms: None, after: vec![], after_any: vec![] },
        ];
        let mut e2 = build_batch_event(
            "antigravity",
            "batch",
            &batch_jobs_2,
            &BatchOutput { results: vec![Ok(ok_out), Ok(fail_out.clone())], total_elapsed_ms: 60 },
            &fmt_fail,
        );
        e2.ts = base_ts + 30_000;

        let mut e3 = build_run_event(
            "antigravity",
            "run",
            "cargo test --locked",
            Some("F:\\w\\projA"),
            &fail_out,
            &fmt_fail,
        );
        e3.ts = base_ts + 60_000;

        assert_eq!(e1.op_sig, e2.op_sig);
        assert_eq!(e2.op_sig, e3.op_sig);

        let snap = aggregate(&[e1, e2, e3], TimeWindow::H24, None, None, Vec::new(), base_ts + 90_000);
        assert!(
            snap.alerts.iter().any(|a| a.kind == "failure_loop" && a.severity == "error"),
            "expected failure_loop alert, got {:?}",
            snap.alerts
        );
    }

    #[test]
    fn antigravity_host_spill_risk_alert_triggers_above_10kb() {
        let now = now_unix_ms();
        let out = mk_run_out(&"x".repeat(12_500), false, 0, 0, 0);
        let fmt = FormattedOutput {
            text: "x".repeat(12_500),
            raw_bytes: 12_500,
            sent_bytes: 12_500,
            spilled: false,
        };
        let mut ev = build_run_event("antigravity", "run", "cat big.txt", Some("F:\\w\\projB"), &out, &fmt);
        ev.ts = now - 5_000;
        assert!(ev.host_spill_risk);
        assert!(!ev.spilled);

        let snap = aggregate(&[ev], TimeWindow::H24, None, None, Vec::new(), now);
        assert_eq!(snap.totals.host_spill_risks, 1);
        assert!(snap
            .alerts
            .iter()
            .any(|a| a.kind == "host_spill_risk" && a.client.as_deref() == Some("antigravity")));
    }

    #[test]
    fn rolling_window_buckets_and_cross_filters_match_exact_totals() {
        let now = 2_000_000_000_000u64;
        let out = mk_run_out("ok\n", false, 0, 0, 0);
        let fmt = FormattedOutput {
            text: "ok\n".into(),
            raw_bytes: 1_000,
            sent_bytes: 200,
            spilled: false,
        };

        let mut old_ev = build_run_event("cli", "cli", "echo old", Some("F:\\r\\alpha"), &out, &fmt);
        old_ev.ts = now - (3 * 24 * 60 * 60 * 1_000); // 3 days ago (outside 24h, inside 7d)

        let mut recent_agy = build_run_event("antigravity", "run", "rg foo", Some("F:\\r\\beta"), &out, &fmt);
        recent_agy.ts = now - 60_000;

        let mut recent_cc = build_run_event("claude-code", "run", "fd .", Some("F:\\r\\alpha"), &out, &fmt);
        recent_cc.ts = now - 30_000;

        let events = vec![old_ev, recent_agy, recent_cc];

        let h24 = aggregate(&events, TimeWindow::H24, None, None, Vec::new(), now);
        assert_eq!(h24.totals.events, 2);
        assert_eq!(h24.buckets.len(), 24);
        assert_eq!(h24.buckets.iter().map(|b| b.bytes_saved).sum::<u64>(), h24.totals.bytes_saved);

        let d7 = aggregate(&events, TimeWindow::D7, None, None, Vec::new(), now);
        assert_eq!(d7.totals.events, 3);
        assert_eq!(d7.buckets.len(), 7);

        let filt_agy = aggregate(&events, TimeWindow::D7, Some("antigravity"), None, Vec::new(), now);
        assert_eq!(filt_agy.totals.events, 1);
        assert_eq!(filt_agy.totals.bytes_saved, 800);
        // Pills keep all active hosts visible even when filtered
        assert!(filt_agy.available_clients.contains(&"claude-code".to_string()));

        let filt_proj = aggregate(&events, TimeWindow::D7, None, Some("alpha"), Vec::new(), now);
        assert_eq!(filt_proj.totals.events, 2);
        assert!(filt_proj.totals.p95_ms >= filt_proj.totals.median_ms);
    }

    #[test]
    fn resolve_mcp_client_detects_antigravity_from_env_when_client_name_is_generic() {
        let agy_env = vec![(
            "AGY_REQUIRE_AUTHENTICATED_UI_BOOTSTRAP".to_string(),
            "1".to_string(),
        )];
        assert_eq!(resolve_mcp_client_with_env("", agy_env.clone()), "antigravity");
        assert_eq!(
            resolve_mcp_client_with_env("mcp-client", agy_env.clone()),
            "antigravity"
        );
        assert_eq!(
            resolve_mcp_client_with_env("claude-code", agy_env),
            "claude-code"
        );

        let chrome_env = vec![(
            "CHROME_DEVTOOLS_MCP_JS".to_string(),
            r"C:\Users\demo\AppData\Local\Programs\antigravity\resources\chrome-devtools-mcp.js"
                .to_string(),
        )];
        assert_eq!(
            resolve_mcp_client_with_env("generic-host", chrome_env),
            "antigravity"
        );
        assert_eq!(
            resolve_mcp_client_with_env("generic-host", Vec::new()),
            "other"
        );

        assert_eq!(normalize_client("zcode"), "zcode");
        assert_eq!(normalize_client("zcode-cli"), "zcode");
        assert_eq!(normalize_client("zcode-mcp"), "zcode");
        assert_eq!(normalize_client("dsh"), "dsh");
        assert_eq!(normalize_client("dsh-mcp-client"), "dsh");
        assert_eq!(normalize_client("dsh-plugin-mcp"), "dsh");
        assert_eq!(normalize_client("DeepSeek Harness"), "dsh");
        assert_eq!(client_display_name("zcode"), "ZCode");
        assert_eq!(client_display_name("dsh"), "DSH");

        let zcode_env = vec![("ZCODE_WORKSPACE_ROOT".to_string(), "C:\\proj".to_string())];
        assert_eq!(resolve_mcp_client_with_env("", zcode_env), "zcode");

        // Static *_HOME / *_DIR / *_CONFIG / *_API_KEY env vars MUST NOT attribute generic hosts
        for static_var in [
            ("DSH_HOME", "C:\\Users\\demo\\.dsh"),
            ("HERMES_HOME", "C:\\Users\\demo\\.hermes"),
            ("OPENCODE_CONFIG", "C:\\cfg\\opencode.json"),
            ("MUSE_HOME", "C:\\Users\\demo\\.muse"),
            ("PI_CODING_AGENT_DIR", "C:\\Users\\demo\\.pi\\agent"),
            ("GROK_API_KEY", "xai-secret"),
            ("CODEX_HOME", "C:\\Users\\demo\\.codex"),
            ("CLAUDE_CODE_API_KEY", "sk-secret"),
            ("CURSOR_DIR", "C:\\Users\\demo\\.cursor"),
            ("WINDSURF_CONFIG", "C:\\cfg"),
        ] {
            let env = vec![(static_var.0.to_string(), static_var.1.to_string())];
            assert_eq!(
                resolve_mcp_client_with_env("", env),
                "other",
                "static env var {} should not trigger client attribution",
                static_var.0
            );
        }

        // Runtime-only session/agent markers DO attribute accurately
        assert_eq!(
            resolve_mcp_client_with_env("", vec![("DSH_SESSION_ID".into(), "s1".into())]),
            "dsh"
        );
        assert_eq!(
            resolve_mcp_client_with_env("", vec![("GROK_SESSION_ID".into(), "g1".into())]),
            "grok"
        );
        assert_eq!(
            resolve_mcp_client_with_env("", vec![("HERMES_SESSION_ID".into(), "h1".into())]),
            "hermes"
        );
        assert_eq!(
            resolve_mcp_client_with_env("", vec![("OPENCODE_SESSION_ID".into(), "o1".into())]),
            "opencode"
        );
        assert_eq!(
            resolve_mcp_client_with_env("", vec![("MUSE_SESSION_ID".into(), "m1".into())]),
            "muse"
        );
        assert_eq!(
            resolve_mcp_client_with_env("", vec![("CLAUDE_CODE_ENTRYPOINT".into(), "cli".into())]),
            "claude-code"
        );
        assert_eq!(
            resolve_mcp_client_with_env("", vec![("CODEX_THREAD_ID".into(), "t1".into())]),
            "codex"
        );
        assert_eq!(
            resolve_mcp_client_with_env("", vec![("CURSOR_TRACE_ID".into(), "tr1".into())]),
            "cursor"
        );

        assert_eq!(normalize_client("grok-cli"), "grok");
        assert_eq!(normalize_client("hermes-agent"), "hermes");
        assert_eq!(client_display_name("grok"), "Grok");
        assert_eq!(client_display_name("hermes"), "Hermes");

        assert_eq!(normalize_client("opencode-cli"), "opencode");
        assert_eq!(normalize_client("muse"), "muse");
        assert_eq!(normalize_client("Muse Code"), "muse");
        assert_eq!(normalize_client("amusement"), "other");
        assert_eq!(client_display_name("opencode"), "OpenCode");
        assert_eq!(client_display_name("muse"), "Muse");

        // Gemini CLI must NOT be misclassified as Antigravity; claude_code must map to claude-code
        assert_eq!(normalize_client("gemini"), "other");
        assert_eq!(normalize_client("gemini-cli"), "other");
        assert_eq!(normalize_client("antigravity"), "antigravity");
        assert_eq!(normalize_client("agy"), "antigravity");
        assert_eq!(normalize_client("claude_code"), "claude-code");
        assert_eq!(normalize_client("claude-code"), "claude-code");
        assert_eq!(normalize_client("claude-desktop"), "claude-desktop");

        assert_eq!(normalize_client("pi"), "pi");
        assert_eq!(normalize_client("pi-coding-agent"), "pi");
        assert_eq!(normalize_client("Pi"), "pi");
        assert_eq!(normalize_client("pilot"), "other");
        assert_eq!(client_display_name("pi"), "Pi");

        let pi_env = vec![("PI_CODING_AGENT".to_string(), "true".to_string())];
        assert_eq!(resolve_mcp_client_with_env("", pi_env), "pi");
        let pi_session_env = vec![("PI_SESSION_ID".to_string(), "abc".to_string())];
        assert_eq!(resolve_mcp_client_with_env("generic-host", pi_session_env), "pi");
    }

    #[test]
    fn extract_primary_ops_respects_quotes_in_paths_regex_and_inline_scripts() {
        assert_eq!(
            extract_primary_ops(
                "\"C:/Users/Demo User/.cargo/bin/cargo.exe\" build --release --offline"
            ),
            vec!["cargo"]
        );
        assert_eq!(
            extract_primary_ops("rg -n 'Sonnet|haiku|opus|gpt4o' src/"),
            vec!["rg"]
        );
        assert_eq!(
            extract_primary_ops("python -c \"import json; p = 1; reqs = 2\""),
            vec!["python"]
        );
        assert_eq!(
            extract_primary_ops("& 'f:/repos/fastsh/target/release/fastsh.exe' ui"),
            vec!["fastsh"]
        );
    }

    #[test]
    fn metrics_scrubs_unknown_verbs_urls_heredocs_and_userprofile_pii() {
        // Unknown binary, URL, heredoc body secrets, and $VAR all map to `"cmd"` (never leak)
        let ops = extract_primary_ops(
            "cat <<'EOF'\nghp_SuperSecretToken12345\nhttps://user:pass@secret.example/cargo?tok=xyz\nEOF",
        );
        assert_eq!(ops, vec!["cat", "cmd"]);

        let custom_ops = extract_primary_ops(
            "C:\\tools\\internal-secret-tool.exe --flag | https://api.secret.local/v1/rg | $SECRET_CMD",
        );
        assert_eq!(custom_ops, vec!["cmd"]);
        let serialized_ops = serde_json::to_string(&custom_ops).unwrap();
        assert!(!serialized_ops.contains("internal-secret-tool"));
        assert!(!serialized_ops.contains("secret.local"));
        assert!(!serialized_ops.contains("SECRET_CMD"));

        // %USERPROFILE% / home dir maps to "~" (zero Windows username PII)
        assert_eq!(
            sanitize_project_with_home(Some(r"C:\Users\AliceUser"), Some(r"C:\Users\AliceUser")),
            "~"
        );
        assert_eq!(
            sanitize_project_with_home(Some("C:/Users/AliceUser/"), Some(r"C:\Users\AliceUser")),
            "~"
        );
        assert_eq!(
            sanitize_project_with_home(Some("/c/Users/AliceUser"), Some(r"C:\Users\AliceUser")),
            "~"
        );
        assert_eq!(sanitize_project_with_home(Some(r"C:\Users\OtherUser"), None), "~");
        assert_eq!(
            sanitize_project_with_home(
                Some(r"C:\Users\AliceUser\repos\fastsh"),
                Some(r"C:\Users\AliceUser")
            ),
            "fastsh"
        );
    }

    #[test]
    fn session_event_and_p1_aggregation_and_alert_invariants_hold() {
        let sev = build_session_event("claude_code", "read", Some(r"C:\Users\AliceUser"), 12, 240, false);
        assert_eq!(sev.builtin, 0, "session event must record builtin == 0");
        assert_eq!(sev.external, 0);
        assert_eq!(sev.jobs, 0);
        assert_eq!(sev.client, "claude-code");
        assert_eq!(sev.project, "~");

        // TimeWindow::All with span not divisible by 14 must NOT drop oldest event
        let now = 2_000_000_000_000u64;
        let out = mk_run_out("ok\n", false, 0, 0, 0);
        let fmt = FormattedOutput {
            text: "ok\n".into(),
            raw_bytes: 1_000,
            sent_bytes: 200,
            spilled: false,
        };
        let mut oldest = build_run_event("cli", "cli", "echo old", Some("F:\\r\\alpha"), &out, &fmt);
        oldest.ts = now - 86_400_000; // 86_400_000 % 14 == 8
        let mut newest = build_run_event("cli", "cli", "echo new", Some("F:\\r\\alpha"), &out, &fmt);
        newest.ts = now - 100;
        let all_snap = aggregate(&[oldest, newest], TimeWindow::All, None, None, Vec::new(), now);
        assert_eq!(all_snap.buckets.len(), 14);
        assert_eq!(all_snap.buckets.iter().map(|b| b.events).sum::<u64>(), 2);
        assert_eq!(
            all_snap.buckets.iter().map(|b| b.bytes_saved).sum::<u64>(),
            all_snap.totals.bytes_saved
        );

        // Mixed batch where sent_b > web_raw_b still attributes proportional web_trimmed_b
        let mixed_jobs = vec![
            BatchJob { id: None, cmd: "fetch https://example.com".into(), cwd: Some("F:\\r\\alpha".into()), timeout_ms: None, after: vec![], after_any: vec![] },
            BatchJob { id: None, cmd: "rg foo".into(), cwd: Some("F:\\r\\alpha".into()), timeout_ms: None, after: vec![], after_any: vec![] },
        ];
        let mixed_web_out = mk_run_out(&"w".repeat(1_000), false, 0, 10_000, 0);
        let mixed_rg_out = mk_run_out(&"s".repeat(10_000), false, 0, 0, 0);
        let mixed_fmt = FormattedOutput {
            text: "x".repeat(11_000),
            raw_bytes: 20_000,
            sent_bytes: 11_000,
            spilled: false,
        };
        let mut mixed_ev = build_batch_event(
            "antigravity",
            "batch",
            &mixed_jobs,
            &BatchOutput { results: vec![Ok(mixed_web_out), Ok(mixed_rg_out)], total_elapsed_ms: 20 },
            &mixed_fmt,
        );
        mixed_ev.ts = now - 500;
        let mixed_snap = aggregate(&[mixed_ev], TimeWindow::H24, None, None, Vec::new(), now);
        assert!(mixed_snap.totals.web_trimmed_b > 0);
        assert_eq!(
            mixed_snap.totals.web_trimmed_b + mixed_snap.totals.shell_trimmed_b,
            mixed_snap.totals.bytes_saved
        );

        // Failure loop reports max 5m streak (5x, not early-break 3x), and host_spill_risk reports max sent_b
        let fail_out = mk_run_out("", true, 1, 0, 0);
        let fail_fmt = FormattedOutput { text: "err".into(), raw_bytes: 3, sent_bytes: 3, spilled: false };
        let mut loop_evs = Vec::new();
        for i in 0..5u64 {
            let mut ev = build_run_event("antigravity", "run", "cargo test", Some("F:\\r\\alpha"), &fail_out, &fail_fmt);
            ev.ts = now - (5 - i) * 10_000;
            loop_evs.push(ev);
        }
        let big_out = mk_run_out(&"x".repeat(50_000), false, 0, 0, 0);
        let mut big_ev = build_run_event(
            "antigravity",
            "run",
            "cat big.txt",
            Some("F:\\r\\alpha"),
            &big_out,
            &FormattedOutput { text: "x".repeat(50_000), raw_bytes: 50_000, sent_bytes: 50_000, spilled: false },
        );
        big_ev.ts = now - 2_000;
        let small_out = mk_run_out(&"x".repeat(11_000), false, 0, 0, 0);
        let mut small_ev = build_run_event(
            "antigravity",
            "run",
            "cat mid.txt",
            Some("F:\\r\\alpha"),
            &small_out,
            &FormattedOutput { text: "x".repeat(11_000), raw_bytes: 11_000, sent_bytes: 11_000, spilled: false },
        );
        small_ev.ts = now - 1_000;
        loop_evs.push(big_ev);
        loop_evs.push(small_ev);

        let alert_snap = aggregate(&loop_evs, TimeWindow::H24, None, None, Vec::new(), now);
        let loop_alert = alert_snap.alerts.iter().find(|a| a.kind == "failure_loop").unwrap();
        assert!(loop_alert.title.contains("(5x in 5m)"), "got {}", loop_alert.title);
        assert_eq!(loop_alert.params.get("streak").and_then(|v| v.as_u64()), Some(5));
        assert_eq!(loop_alert.params.get("total").and_then(|v| v.as_u64()), Some(5));
        assert_eq!(loop_alert.params.get("client").and_then(|v| v.as_str()), Some("antigravity"));
        let spill_alert = alert_snap.alerts.iter().find(|a| a.kind == "host_spill_risk").unwrap();
        assert!(spill_alert.detail.contains(&fmt_bytes(50_000)), "got {}", spill_alert.detail);
        assert_eq!(spill_alert.params.get("max_bytes").and_then(|v| v.as_u64()), Some(50_000));
        assert_eq!(spill_alert.params.get("antigravity").and_then(|v| v.as_bool()), Some(true));
    }

    #[test]
    fn shared_savings_config_and_structured_alert_params_work_across_cli_and_ui() {
        let now = 2_000_000_000_000u64;
        let out = mk_run_out("ok\n", false, 0, 0, 0);
        let fmt = FormattedOutput {
            text: "ok\n".into(),
            raw_bytes: 3_800,
            sent_bytes: 0,
            spilled: false,
        };
        let mut ev1 = build_run_event("claude-code", "run", "rg foo", Some("F:\\r\\alpha"), &out, &fmt);
        ev1.ts = now - 10_000;
        ev1.jobs = 3; // 2 turns avoided

        let idle_agent = AgentStatus {
            id: "codex",
            name: "Codex CLI",
            detected: true,
            configured: true,
            default_preset: Some("chatgpt"),
        };
        let snap = aggregate(&[ev1], TimeWindow::H24, None, None, vec![idle_agent], now);
        assert_eq!(snap.savings_config, DEFAULT_SAVINGS_CONFIG);
        assert_eq!(snap.totals.est_tokens_saved, 1_000); // 3800 / 3.8
        let (preset_id, rate) = snap.savings_config.effective_preset(&snap.agents, &snap.by_client);
        assert_eq!(preset_id, "claude");
        assert!((rate - 3.0).abs() < 1e-9);
        let est = snap.savings_config.estimate(&snap.totals, Some(rate));
        assert_eq!(est.trimmed_tokens, 1_000);
        assert_eq!(est.turn_tokens, 20_000);
        assert_eq!(est.total_tokens, 21_000);
        assert!((est.time_sec - 5.3).abs() < 1e-9); // 2 * 2.5 + 1 * 0.3

        let cli = format_stats_cli(&snap);
        assert!(cli.contains("Claude @ $3.00/M, 300ms/spawn, 2.5s/turn, 10K tok/turn"), "cli:\n{cli}");
        assert!(cli.contains("~$0.06"), "cli:\n{cli}");

        let idle_alert = snap.alerts.iter().find(|a| a.kind == "configured_idle").unwrap();
        assert_eq!(idle_alert.params.get("name").and_then(|v| v.as_str()), Some("Codex CLI"));
    }

    #[test]
    fn metrics_writer_coalesces_and_persists_in_order_across_flush_and_shutdown() {
        let tmp = std::env::temp_dir().join(format!(
            "fastsh-metrics-writer-order-{}.jsonl",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

        let out = mk_run_out("ok\n", false, 0, 0, 0);
        let fmt = FormattedOutput {
            text: "ok\n".into(),
            raw_bytes: 3,
            sent_bytes: 3,
            spilled: false,
        };
        let base_ev = build_run_event("antigravity", "run", "rg foo src/", Some(r"C:\r\demo"), &out, &fmt);

        let writer = MetricsWriter::new();
        for i in 0..10u64 {
            let mut ev = base_ev.clone();
            ev.ts = 1_700_000_000_000 + i;
            assert!(writer.enqueue_to_path(tmp.clone(), ev));
        }
        assert!(writer.flush(std::time::Duration::from_secs(5)));
        assert_eq!(writer.dropped_count(), 0);

        let mid = read_events_from_path(&tmp);
        assert_eq!(mid.len(), 10);
        assert_eq!(mid[0].ts, 1_700_000_000_000);
        assert_eq!(mid[9].ts, 1_700_000_000_009);

        for i in 10..15u64 {
            let mut ev = base_ev.clone();
            ev.ts = 1_700_000_000_000 + i;
            assert!(writer.enqueue_to_path(tmp.clone(), ev));
        }
        writer.shutdown();
        assert_eq!(writer.dropped_count(), 0);
        assert!(!writer.enqueue_to_path(tmp.clone(), base_ev));

        let final_events = read_events_from_path(&tmp);
        assert_eq!(final_events.len(), 15);
        for (idx, ev) in final_events.iter().enumerate() {
            assert_eq!(ev.ts, 1_700_000_000_000 + idx as u64);
        }
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn metrics_writer_accounts_for_all_dropped_events_and_drops_cleanly_when_unused() {
        drop(MetricsWriter::new());

        let tmp = std::env::temp_dir().join(format!(
            "fastsh-metrics-writer-bounded-{}.jsonl",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

        let out = mk_run_out("ok\n", false, 0, 0, 0);
        let fmt = FormattedOutput {
            text: "ok\n".into(),
            raw_bytes: 3,
            sent_bytes: 3,
            spilled: false,
        };
        let base_ev = build_run_event("cli", "run", "echo ok", Some(r"C:\r\demo"), &out, &fmt);

        let writer = MetricsWriter::with_capacity(1);
        let mut accepted = 0usize;
        for i in 0..64u64 {
            let mut ev = base_ev.clone();
            ev.ts = 1_700_000_000_000 + i;
            if writer.enqueue_to_path(tmp.clone(), ev) {
                accepted += 1;
            }
        }
        writer.shutdown();

        let written = read_events_from_path(&tmp);
        assert_eq!(written.len(), accepted);
        assert_eq!(written.len() + writer.dropped_count() as usize, 64);
        assert!(accepted >= 1);
        let _ = fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn metrics_writer_rotates_large_ledger_via_reverse_tail_preserving_newest_events() {
        let dir = std::env::temp_dir().join(format!("fastsh-metrics-rotate-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tmp = dir.join("metrics.jsonl");

        let out = mk_run_out("ok\n", false, 0, 0, 0);
        let fmt = FormattedOutput {
            text: "ok\n".into(),
            raw_bytes: 128,
            sent_bytes: 64,
            spilled: false,
        };
        let sample_ev = build_run_event(
            "antigravity",
            "run",
            "rg -n foo src/",
            Some(r"C:\r\fastsh"),
            &out,
            &fmt,
        );
        let sample_line = format!("{}\n", serde_json::to_string(&sample_ev).unwrap());
        let target_lines = (MAX_LEDGER_BYTES as usize / sample_line.len()) + 50;
        let mut seed = String::with_capacity(target_lines * sample_line.len() + 256);
        for i in 0..target_lines {
            let mut ev = sample_ev.clone();
            ev.ts = 1_700_000_000_000 + i as u64;
            seed.push_str(&serde_json::to_string(&ev).unwrap());
            seed.push('\n');
            if i % 500 == 0 {
                seed.push_str("{corrupt_json_line\n\n");
            }
        }
        fs::write(&tmp, seed.as_bytes()).unwrap();
        assert!(fs::metadata(&tmp).unwrap().len() > MAX_LEDGER_BYTES);

        let writer = std::sync::Arc::new(MetricsWriter::new());
        let base_new_ts = 1_700_000_000_000 + target_lines as u64;
        for i in 0..128u64 {
            let mut ev = sample_ev.clone();
            ev.ts = base_new_ts + i;
            assert!(writer.enqueue_to_path(tmp.clone(), ev));
        }

        let writer_shutdown = writer.clone();
        tokio::task::spawn_blocking(move || writer_shutdown.shutdown())
            .await
            .unwrap();

        let final_len = fs::metadata(&tmp).unwrap().len();
        let final_events = read_events_from_path(&tmp);
        assert!(
            final_len <= MAX_LEDGER_BYTES,
            "expected rotated ledger <= {MAX_LEDGER_BYTES} B, got {final_len} B"
        );
        assert!(final_events.len() >= ROTATE_KEEP_LINES);
        // Verify newest events were preserved in strict chronological order
        let tail_start = final_events.len() - 64;
        for idx in (tail_start + 1)..final_events.len() {
            assert!(final_events[idx].ts >= final_events[idx - 1].ts);
        }
        assert_eq!(final_events.last().unwrap().ts, base_new_ts + 127);

        // SafeAtomicFile leaves zero `.tmp.` files behind
        let leftover_tmps = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .count();
        assert_eq!(leftover_tmps, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_boundary_math_detects_every_64_event_crossing() {
        assert!(!crosses_rotate_boundary(1, 0));
        assert!(crosses_rotate_boundary(0, 1));
        assert!(!crosses_rotate_boundary(1, 1));
        assert!(!crosses_rotate_boundary(63, 1));
        assert!(crosses_rotate_boundary(64, 1));
        assert!(crosses_rotate_boundary(60, 10));
        assert!(!crosses_rotate_boundary(1, 63));
        assert!(crosses_rotate_boundary(1, 64));
        assert!(crosses_rotate_boundary(64, 64));
    }

    #[cfg(windows)]
    #[test]
    fn ledger_lock_times_out_promptly_when_contended_and_recovers_after_release() {
        let path = std::env::temp_dir().join(format!(
            "fastsh-metrics-lock-timeout-{}.jsonl",
            std::process::id()
        ));
        let lock_path = ledger_lock_path(&path);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&lock_path);

        let guard = acquire_ledger_lock_with_timeout(&path, true, Duration::from_millis(50))
            .expect("initial exclusive lock should succeed");

        let t0 = Instant::now();
        assert!(
            acquire_ledger_lock_with_timeout(&path, true, Duration::from_millis(30)).is_none(),
            "contended exclusive lock must time out"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "exclusive lock timeout took too long: {:?}",
            t0.elapsed()
        );

        let t1 = Instant::now();
        assert!(
            acquire_ledger_lock_with_timeout(&path, false, Duration::from_millis(30)).is_none(),
            "contended shared lock must time out"
        );
        assert!(
            t1.elapsed() < Duration::from_millis(500),
            "shared lock timeout took too long: {:?}",
            t1.elapsed()
        );

        let t2 = Instant::now();
        let reset_err = reset_metrics_at_path(&path)
            .expect_err("reset_metrics_at_path must return Err while exclusive lock is held");
        assert!(
            reset_err.contains("lock timed out"),
            "unexpected reset error: {reset_err}"
        );
        assert!(
            t2.elapsed() < Duration::from_secs(2),
            "reset_metrics_at_path hung while contended: {:?}",
            t2.elapsed()
        );

        drop(guard);

        let reacquired = acquire_ledger_lock_with_timeout(&path, true, Duration::from_millis(50));
        assert!(
            reacquired.is_some(),
            "exclusive lock should succeed immediately after guard is dropped"
        );
        drop(reacquired);

        let ok_out = mk_run_out("ok", false, 0, 0, 0);
        let fmt = FormattedOutput {
            text: "ok".into(),
            raw_bytes: 2,
            sent_bytes: 2,
            spilled: false,
        };
        let ev = build_run_event("cli", "run", "echo ok", Some("F:\\w\\projA"), &ok_out, &fmt);
        record_event_to_path(&path, &ev);
        assert_eq!(read_events_from_path(&path).len(), 1);
        assert!(reset_metrics_at_path(&path).is_ok());
        assert!(read_events_from_path(&path).is_empty());

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&lock_path);
    }

    #[test]
    fn non_agy_clients_do_not_trigger_spill_risk_under_16kb_and_emit_independent_actionable_alerts() {
        let now = now_unix_ms();

        // 1. Non-Antigravity clients stay clear up to the 16,384 B run cap when unspilled
        let ok_cc_out = mk_run_out(&"x".repeat(12_500), false, 0, 0, 0);
        let ok_cc_fmt = FormattedOutput {
            text: "x".repeat(12_500),
            raw_bytes: 12_500,
            sent_bytes: 12_500,
            spilled: false,
        };
        let mut ok_cc = build_run_event("claude-code", "run", "cat mid.txt", Some("F:\\w\\projA"), &ok_cc_out, &ok_cc_fmt);
        ok_cc.ts = now - 5_000;

        let ok_pi_out = mk_run_out(&"x".repeat(16_384), false, 0, 0, 0);
        let ok_pi_fmt = FormattedOutput {
            text: "x".repeat(16_384),
            raw_bytes: 16_384,
            sent_bytes: 16_384,
            spilled: false,
        };
        let mut ok_pi = build_run_event("pi", "run", "rg foo", Some("F:\\w\\projA"), &ok_pi_out, &ok_pi_fmt);
        ok_pi.ts = now - 4_000;

        assert!(!ok_cc.host_spill_risk);
        assert!(!ok_pi.host_spill_risk);
        let clear_snap = aggregate(&[ok_cc, ok_pi], TimeWindow::H24, None, None, Vec::new(), now);
        assert_eq!(clear_snap.totals.host_spill_risks, 0);
        assert!(!clear_snap.alerts.iter().any(|a| a.kind == "host_spill_risk"));

        // 2. When both Antigravity (>10 KB) and non-Antigravity (>16 KB) emit oversized outputs,
        //    BOTH emit independent alerts carrying project, max_bytes, and ranked offending ops
        let mut agy_ev = build_run_event(
            "antigravity",
            "run",
            "fetch https://example.com",
            Some("F:\\w\\projAgy"),
            &mk_run_out(&"a".repeat(11_500), false, 0, 0, 0),
            &FormattedOutput {
                text: "a".repeat(11_500),
                raw_bytes: 11_500,
                sent_bytes: 11_500,
                spilled: false,
            },
        );
        agy_ev.ts = now - 3_000;

        let mut big_cc = build_run_event(
            "claude-code",
            "run",
            "cat huge.log",
            Some("F:\\w\\projX"),
            &mk_run_out(&"b".repeat(24_000), false, 0, 0, 0),
            &FormattedOutput {
                text: "b".repeat(24_000),
                raw_bytes: 24_000,
                sent_bytes: 24_000,
                spilled: false,
            },
        );
        big_cc.ts = now - 2_000;

        let mut big_pi = build_run_event(
            "pi",
            "run",
            "rg bigpat",
            Some("F:\\w\\projY"),
            &mk_run_out(&"c".repeat(19_000), false, 0, 0, 0),
            &FormattedOutput {
                text: "c".repeat(19_000),
                raw_bytes: 19_000,
                sent_bytes: 19_000,
                spilled: false,
            },
        );
        big_pi.ts = now - 1_000;

        assert!(agy_ev.host_spill_risk);
        assert!(big_cc.host_spill_risk);
        assert!(big_pi.host_spill_risk);

        let snap = aggregate(&[agy_ev, big_cc, big_pi], TimeWindow::H24, None, None, Vec::new(), now);
        let spill_alerts: Vec<&DiagnosticAlert> = snap
            .alerts
            .iter()
            .filter(|a| a.kind == "host_spill_risk")
            .collect();
        assert_eq!(spill_alerts.len(), 2, "expected independent agy + non-agy alerts");

        let other = spill_alerts
            .iter()
            .find(|a| a.params.get("antigravity").and_then(|v| v.as_bool()) == Some(false))
            .unwrap();
        assert_eq!(other.params.get("count").and_then(|v| v.as_u64()), Some(2));
        assert_eq!(other.params.get("max_bytes").and_then(|v| v.as_u64()), Some(24_000));
        assert_eq!(other.params.get("top_op").and_then(|v| v.as_str()), Some("cat"));
        assert_eq!(other.project.as_deref(), Some("projX"));
        assert!(other.title.contains(">16 KB"), "{}", other.title);
        assert!(other.detail.contains("projX"), "{}", other.detail);
        assert!(other.detail.contains("cat"), "{}", other.detail);
        assert!(other.detail.contains("rg"), "{}", other.detail);
    }

    #[test]
    fn posix_exit_one_non_errors_are_not_counted_as_failures_and_loops_are_capped() {
        let fmt = FormattedOutput {
            text: String::new(),
            raw_bytes: 0,
            sent_bytes: 0,
            spilled: false,
        };
        let exit1_clean = mk_run_out("", false, 1, 0, 0);
        let mut exit1_stderr = mk_run_out("", false, 1, 0, 0);
        exit1_stderr.stderr = "[blocked by --root]".to_string();
        let exit2 = mk_run_out("", false, 2, 0, 0);

        // Normal exit-1 outcomes (no match / files differ / predicate false) do NOT count as failures.
        for cmd in [
            "rg missing_symbol src/",
            "cat foo.txt | rg missing_symbol",
            "grep nope file.txt",
            "diff a.txt b.txt",
            "test -f nonexistent",
            "[ -d nonexistent ]",
        ] {
            let ev = build_run_event("cli", "run", cmd, Some("F:\\r\\alpha"), &exit1_clean, &fmt);
            assert_eq!(ev.failed, 0, "expected exit-1 non-error for `{cmd}`");
        }

        // Real errors (stderr on exit 1, exit >= 2, or other commands like cargo/echo) STILL count.
        assert_eq!(
            build_run_event("cli", "run", "rg x ../outside", Some("F:\\r\\alpha"), &exit1_stderr, &fmt).failed,
            1
        );
        assert_eq!(
            build_run_event("cli", "run", "diff missing1 missing2", Some("F:\\r\\alpha"), &exit2, &fmt).failed,
            1
        );
        assert_eq!(
            build_run_event("cli", "run", "cargo check", Some("F:\\r\\alpha"), &exit1_clean, &fmt).failed,
            1
        );

        // Failure-loop alerts are capped at 5 (most recent first) and clarify streak vs total.
        let now = 2_000_000_000_000u64;
        let mut events = Vec::new();
        for g in 0..8u64 {
            let cmd = format!("cargo test case_{g}");
            let base_ts = now - (8 - g) * 600_000;
            // Create 3 failures within 5m + 1 earlier failure outside the 5m window (total=4, streak=3)
            for offset in [400_000u64, 30_000, 20_000, 10_000] {
                let mut ev = build_run_event("antigravity", "run", &cmd, Some("F:\\r\\alpha"), &exit2, &fmt);
                ev.ts = base_ts.saturating_sub(offset);
                events.push(ev);
            }
        }
        let snap = aggregate(&events, TimeWindow::H24, None, None, Vec::new(), now);
        let loops: Vec<&DiagnosticAlert> = snap
            .alerts
            .iter()
            .filter(|a| a.kind == "failure_loop")
            .collect();
        assert_eq!(loops.len(), 5, "failure_loop alerts must be capped at 5");
        assert!(
            loops[0].detail.contains("3x in 5m (4x total)"),
            "expected explicit streak + total detail, got: {}",
            loops[0].detail
        );
    }

    #[test]
    fn clear_alerts_hides_old_alerts_preserves_totals_and_surfaces_new_alerts() {
        let tmp = std::env::temp_dir().join(format!(
            "fastsh-clear-alerts-{}-{}.jsonl",
            std::process::id(),
            now_unix_ms()
        ));
        let marker = alerts_cleared_path(&tmp);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&marker);

        let now = 2_000_000_000_000u64;
        let fail_out = mk_run_out("", true, 2, 0, 0);
        let big_fmt = FormattedOutput {
            text: "x".repeat(12_000),
            raw_bytes: 50_000,
            sent_bytes: 12_000,
            spilled: false,
        };
        let mut events = Vec::new();
        // 10 external failing/large events before clear -> triggers failure_loop, host_spill_risk, external_drag
        for i in 0..10u64 {
            let mut ev = build_run_event("antigravity", "run", "cargo check", Some("F:\\r\\alpha"), &fail_out, &big_fmt);
            ev.ts = now - 60_000 + i * 1_000;
            events.push(ev);
        }
        let idle_agent = AgentStatus {
            id: "cursor",
            name: "Cursor",
            default_preset: Some("claude"),
            detected: true,
            configured: true,
        };

        let before = aggregate_with_alerts_since(
            &events,
            TimeWindow::H24,
            None,
            None,
            vec![idle_agent.clone()],
            now,
            0,
        );
        assert!(before.alerts.iter().any(|a| a.kind == "failure_loop"));
        assert!(before.alerts.iter().any(|a| a.kind == "host_spill_risk"));
        assert!(before.alerts.iter().any(|a| a.kind == "external_drag"));
        assert!(before.alerts.iter().any(|a| a.kind == "configured_idle"));

        // Persist clear timestamp and verify all prior alerts vanish while totals remain intact.
        clear_alerts_at_path(&tmp, now).expect("clear_alerts_at_path should succeed");
        assert_eq!(read_alerts_cleared_ms(&tmp), now);

        let cleared = aggregate_with_alerts_since(
            &events,
            TimeWindow::H24,
            None,
            None,
            vec![idle_agent.clone()],
            now + 5_000,
            read_alerts_cleared_ms(&tmp),
        );
        assert!(cleared.alerts.is_empty(), "expected 0 alerts after clear, got: {:?}", cleared.alerts);
        assert_eq!(cleared.total_ledger_events, before.total_ledger_events);
        assert_eq!(cleared.totals.commands, before.totals.commands);
        assert_eq!(cleared.totals.bytes_saved, before.totals.bytes_saved);

        // New failing loop after clear timestamp must still appear.
        for i in 1..=3u64 {
            let mut ev = build_run_event("antigravity", "run", "python train.py", Some("F:\\r\\alpha"), &fail_out, &big_fmt);
            ev.ts = now + i * 1_000;
            events.push(ev);
        }
        let after_new = aggregate_with_alerts_since(
            &events,
            TimeWindow::H24,
            None,
            None,
            vec![idle_agent],
            now + 10_000,
            read_alerts_cleared_ms(&tmp),
        );
        assert!(after_new.alerts.iter().any(|a| a.kind == "failure_loop"));
        assert!(after_new.alerts.iter().any(|a| a.kind == "host_spill_risk"));
        assert!(!after_new.alerts.iter().any(|a| a.kind == "configured_idle"));

        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&marker);
    }

    #[test]
    fn slowest_op_skips_shell_preambles_and_prefers_external_when_external_ran() {
        let fmt = FormattedOutput {
            text: "ok".into(),
            raw_bytes: 2,
            sent_bytes: 2,
            spilled: false,
        };

        let ext_out = mk_run_out("ok", true, 0, 0, 0);
        let ev1 = build_run_event(
            "antigravity",
            "run",
            "export PATH=\"/tool/bin:$PATH\" && cargo test",
            Some("F:\\r\\alpha"),
            &ext_out,
            &fmt,
        );
        assert_eq!(ev1.ops, vec!["export", "cargo"]);
        assert_eq!(ev1.slowest_op.as_deref(), Some("cargo"));

        let ev2 = build_run_event(
            "antigravity",
            "run",
            "export FOO=1 && which cargo && cargo build --release",
            Some("F:\\r\\alpha"),
            &ext_out,
            &fmt,
        );
        assert_eq!(ev2.slowest_op.as_deref(), Some("cargo"));

        let builtin_out = mk_run_out("match", false, 0, 0, 0);
        let ev3 = build_run_event(
            "antigravity",
            "run",
            "cd sub && rg foo src | head -n 5",
            Some("F:\\r\\alpha"),
            &builtin_out,
            &fmt,
        );
        assert_eq!(ev3.slowest_op.as_deref(), Some("rg"));

        let ev4 = build_run_event(
            "antigravity",
            "run",
            "rg --unsupported-flag foo",
            Some("F:\\r\\alpha"),
            &ext_out,
            &fmt,
        );
        assert_eq!(ev4.slowest_op.as_deref(), Some("rg"));

        let ev5 = build_run_event(
            "antigravity",
            "run",
            "cd /tmp",
            Some("F:\\r\\alpha"),
            &builtin_out,
            &fmt,
        );
        assert_eq!(ev5.slowest_op.as_deref(), Some("cd"));

        let ev6 = build_run_event(
            "antigravity",
            "run",
            "export FOO=1",
            Some("F:\\r\\alpha"),
            &builtin_out,
            &fmt,
        );
        assert_eq!(ev6.slowest_op.as_deref(), Some("export"));

        let mut fast_out = mk_run_out("ok", false, 0, 0, 0);
        fast_out.elapsed_ms = 2;
        let mut slow_out = mk_run_out("ok", true, 0, 0, 0);
        slow_out.elapsed_ms = 120;
        let jobs = vec![
            BatchJob {
                id: None,
                cmd: "echo ok".into(),
                cwd: Some("F:\\r\\alpha".into()),
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            },
            BatchJob {
                id: None,
                cmd: "export FOO=1 && cargo clippy".into(),
                cwd: Some("F:\\r\\alpha".into()),
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            },
        ];
        let batch_ev = build_batch_event(
            "antigravity",
            "batch",
            &jobs,
            &BatchOutput {
                results: vec![Ok(fast_out), Ok(slow_out)],
                total_elapsed_ms: 120,
            },
            &fmt,
        );
        assert_eq!(batch_ev.slowest_op.as_deref(), Some("cargo"));
    }

    #[test]
    fn diagnostic_alerts_filter_preamble_verbs_when_substantive_ops_exist() {
        let now = 1_700_000_200_000u64;
        let mut ext_fail_out = mk_run_out("", true, 1, 0, 0);
        ext_fail_out.elapsed_ms = 250;
        let big_fmt = FormattedOutput {
            text: "x".repeat(12_000),
            raw_bytes: 20_000,
            sent_bytes: 12_000,
            spilled: false,
        };

        let mut events = Vec::new();
        for i in 0..9u64 {
            let mut ev = build_run_event(
                "antigravity",
                "run",
                "export PATH=/tmp && cargo test",
                Some("F:\\r\\alpha"),
                &ext_fail_out,
                &big_fmt,
            );
            ev.ts = now - 60_000 + i * 1_000;
            events.push(ev);
        }
        let mut legacy = build_run_event(
            "antigravity",
            "run",
            "export PATH=/tmp && cargo test",
            Some("F:\\r\\alpha"),
            &ext_fail_out,
            &big_fmt,
        );
        legacy.ts = now - 5_000;
        legacy.slowest_op = Some("export".to_string());
        events.push(legacy);

        let snap = aggregate(&events, TimeWindow::H24, None, None, Vec::new(), now);

        let ext_alert = snap
            .alerts
            .iter()
            .find(|a| a.kind == "external_drag")
            .expect("expected external_drag alert");
        assert_eq!(
            ext_alert.params.get("top_op").and_then(|v| v.as_str()),
            Some("cargo"),
            "detail: {}",
            ext_alert.detail
        );
        assert!(!ext_alert.detail.contains("`export`"), "detail: {}", ext_alert.detail);

        let spill_alert = snap
            .alerts
            .iter()
            .find(|a| a.kind == "host_spill_risk")
            .expect("expected host_spill_risk alert");
        assert!(spill_alert.detail.contains("cargo ("), "detail: {}", spill_alert.detail);
        assert!(!spill_alert.detail.contains("export ("), "detail: {}", spill_alert.detail);
        let top_ops = spill_alert.params["top_ops"].as_array().unwrap();
        assert_eq!(top_ops.len(), 1);
        assert_eq!(top_ops[0]["op"].as_str(), Some("cargo"));

        let loop_alert = snap
            .alerts
            .iter()
            .find(|a| a.kind == "failure_loop")
            .expect("expected failure_loop alert");
        assert_eq!(
            loop_alert.params.get("verbs").and_then(|v| v.as_str()),
            Some("cargo"),
            "detail: {}",
            loop_alert.detail
        );

        let mut solo_events = Vec::new();
        for i in 0..3u64 {
            let mut ev = build_run_event(
                "antigravity",
                "run",
                "cd missing_dir",
                Some("F:\\r\\alpha"),
                &ext_fail_out,
                &big_fmt,
            );
            ev.ts = now - 10_000 + i * 1_000;
            solo_events.push(ev);
        }
        let solo_snap = aggregate(&solo_events, TimeWindow::H24, None, None, Vec::new(), now);
        let solo_loop = solo_snap
            .alerts
            .iter()
            .find(|a| a.kind == "failure_loop")
            .expect("expected solo failure_loop");
        assert_eq!(
            solo_loop.params.get("verbs").and_then(|v| v.as_str()),
            Some("cd")
        );
        let solo_spill = solo_snap
            .alerts
            .iter()
            .find(|a| a.kind == "host_spill_risk")
            .expect("expected solo host_spill_risk");
        assert!(solo_spill.detail.contains("cd ("), "detail: {}", solo_spill.detail);
    }

    #[test]
    fn extract_primary_ops_handles_wrappers_redirects_comments_loops_and_guards() {
        assert_eq!(extract_primary_ops("env RUST_LOG=debug cargo test"), vec!["cargo"]);
        assert_eq!(extract_primary_ops("env -u HOME -C sub -- cargo build"), vec!["cargo"]);
        assert_eq!(extract_primary_ops("timeout 300 cargo test"), vec!["cargo"]);
        assert_eq!(
            extract_primary_ops("timeout -k 5s --signal=KILL 1m npm test"),
            vec!["npm"]
        );
        assert_eq!(extract_primary_ops("nohup nice -n 10 python train.py"), vec!["python"]);
        assert_eq!(
            extract_primary_ops("sudo -u builder env FOO=1 git status"),
            vec!["git"]
        );
        // Transparent shell wrappers with flags
        assert_eq!(extract_primary_ops("command -v cargo"), vec!["cargo"]);
        assert_eq!(extract_primary_ops("time -p cargo test"), vec!["cargo"]);
        assert_eq!(extract_primary_ops("exec -a app python main.py"), vec!["python"]);
        assert_eq!(extract_primary_ops("builtin cd /tmp && rg foo"), vec!["cd", "rg"]);
        // Bare wrappers still record themselves when known
        assert_eq!(extract_primary_ops("env"), vec!["env"]);
        assert_eq!(extract_primary_ops("env FOO=1"), vec!["env"]);
        assert_eq!(extract_primary_ops("timeout 5"), vec!["timeout"]);
        // Wrapper flag values never leak; unknown wrapped binary stays anonymized
        assert_eq!(extract_primary_ops("sudo -u alice ./secret-tool --x"), vec!["cmd"]);
        // Leading redirections never masquerade as commands
        assert_eq!(extract_primary_ops("2>&1 cargo test"), vec!["cargo"]);
        assert_eq!(extract_primary_ops("> /dev/null rg needle src"), vec!["rg"]);
        assert_eq!(extract_primary_ops("</tmp/secret.txt wc -l"), vec!["wc"]);
        // `#` comments (leading, inline with `;`, and trailing) never create bogus `cmd` verbs
        assert_eq!(extract_primary_ops("# allow-shell\ncargo test"), vec!["cargo"]);
        assert_eq!(extract_primary_ops("rg foo src # note; bar | baz"), vec!["rg"]);
        assert!(extract_primary_ops("# comment only").is_empty());
        // Compound `for` and `case` headers do not leak loop variable names as `cmd`
        assert_eq!(
            extract_primary_ops("for f in *.rs; do rg todo \"$f\"; done"),
            vec!["rg"]
        );
        assert_eq!(
            extract_primary_ops("case \"$os\" in\n  win*) cargo build;;\nesac"),
            vec!["cargo"]
        );
        assert_eq!(
            extract_primary_ops("case \"$os\" in win*) cargo build;; esac"),
            vec!["cargo"]
        );
        // Guards, sourcing, and no-op `:` / `true`
        assert_eq!(
            extract_primary_ops("[ -f Cargo.toml ] && cargo build"),
            vec!["test", "cargo"]
        );
        assert_eq!(extract_primary_ops("[[ -d target ]] && rg foo"), vec!["test", "rg"]);
        assert_eq!(
            extract_primary_ops("source .venv/bin/activate && pytest -q"),
            vec!["source", "pytest"]
        );
        assert_eq!(
            extract_primary_ops(". ~/.cargo/env && cargo build"),
            vec!["source", "cargo"]
        );
        assert_eq!(extract_primary_ops(": && sha256sum file.bin"), vec![":", "sha256sum"]);
    }

    #[test]
    fn select_primary_op_prefers_known_external_tools_over_cmd_and_guards() {
        fn owned(v: &[&str]) -> Vec<String> {
            v.iter().map(|s| s.to_string()).collect()
        }
        assert_eq!(select_primary_op(&owned(&["cmd", "cargo"]), true).as_deref(), Some("cargo"));
        assert_eq!(select_primary_op(&owned(&["rg", "cmd"]), true).as_deref(), Some("cmd"));
        assert_eq!(select_primary_op(&owned(&["source", "pytest"]), true).as_deref(), Some("pytest"));
        assert_eq!(select_primary_op(&owned(&["test", "rg"]), false).as_deref(), Some("rg"));
        assert_eq!(select_primary_op(&owned(&[":", "sha256sum"]), false).as_deref(), Some("sha256sum"));
        assert_eq!(select_primary_op(&owned(&["source"]), true).as_deref(), Some("source"));
        assert_eq!(select_primary_op(&[], true), None);

        let fmt = FormattedOutput {
            text: "ok".into(),
            raw_bytes: 2,
            sent_bytes: 2,
            spilled: false,
        };
        let ext_out = mk_run_out("ok", true, 0, 0, 0);
        let ev = build_run_event(
            "antigravity",
            "run",
            "env RUST_BACKTRACE=1 timeout 600 cargo test --locked",
            Some("F:\\r\\alpha"),
            &ext_out,
            &fmt,
        );
        assert_eq!(ev.slowest_op.as_deref(), Some("cargo"));
    }

    #[test]
    fn command_failure_looks_through_wrappers_comments_and_double_bracket_guards() {
        let no_match = mk_run_out("", false, 1, 0, 0);
        assert!(!is_command_failure("timeout 30 rg needle src", &no_match));
        assert!(!is_command_failure("env LC_ALL=C grep -q x f", &no_match));
        assert!(!is_command_failure("rg needle src\n# trailing comment", &no_match));
        assert!(!is_command_failure("[[ -f missing ]]", &no_match));
        assert!(is_command_failure("timeout 30 cargo test", &no_match));
    }

    #[test]
    fn external_drag_does_not_charge_batch_in_process_time_to_another_job() {
        let now = 1_700_000_300_000u64;
        let fmt = FormattedOutput {
            text: "ok".into(),
            raw_bytes: 2,
            sent_bytes: 2,
            spilled: false,
        };
        let job = |cmd: &str| BatchJob {
            id: None,
            cmd: cmd.into(),
            cwd: Some("F:\\r\\alpha".into()),
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        };

        let mut events = Vec::new();
        for i in 0..10u64 {
            let mut slow_builtin = mk_run_out("hit", false, 0, 0, 0);
            slow_builtin.elapsed_ms = 900;
            let mut fast_external = mk_run_out("clean", true, 0, 0, 0);
            fast_external.elapsed_ms = 10;
            let mut ev = build_batch_event(
                "antigravity",
                "batch",
                &[job("rg needle src"), job("git status")],
                &BatchOutput {
                    results: vec![Ok(slow_builtin), Ok(fast_external)],
                    total_elapsed_ms: 900,
                },
                &fmt,
            );
            ev.ts = now - 60_000 + i * 1_000;
            assert_eq!(ev.slowest_op.as_deref(), Some("rg"));
            events.push(ev);
        }
        for i in 0..2u64 {
            let mut out = mk_run_out("ok", true, 0, 0, 0);
            out.elapsed_ms = 50;
            let mut ev = build_run_event(
                "antigravity",
                "run",
                "export CI=1 && cargo test",
                Some("F:\\r\\alpha"),
                &out,
                &fmt,
            );
            ev.ts = now - 5_000 + i * 1_000;
            events.push(ev);
        }

        let snap = aggregate(&events, TimeWindow::H24, None, None, Vec::new(), now);
        let ext_alert = snap
            .alerts
            .iter()
            .find(|a| a.kind == "external_drag")
            .expect("expected external_drag alert");
        assert_eq!(
            ext_alert.params.get("top_op").and_then(|v| v.as_str()),
            Some("cargo"),
            "detail: {}",
            ext_alert.detail
        );
    }

    fn make_dated_event(ts: u64, client: &str, project: &str) -> MetricEvent {
        MetricEvent {
            v: 1,
            ts,
            client: client.to_string(),
            project: project.to_string(),
            tool: "run".to_string(),
            ops: vec!["echo".to_string()],
            op_sig: "sig1".to_string(),
            jobs: 2,
            builtin: 2,
            external: 0,
            failed: 0,
            timed_out: 0,
            reaped: 0,
            dag: false,
            web_hits: 0,
            web_cached: 0,
            effective_raw_b: 1000,
            web_raw_b: 0,
            sent_b: 250,
            spilled: false,
            host_spill_risk: false,
            ms: 10,
            slowest_ms: 10,
            slowest_op: None,
        }
    }

    #[test]
    fn date_range_parsing_and_validation() {
        assert_eq!(
            NaiveDate::parse("2024-02-29").unwrap(),
            NaiveDate {
                year: 2024,
                month: 2,
                day: 29
            }
        );
        assert!(NaiveDate::parse("2025-02-29").is_err());
        assert!(NaiveDate::parse("2025-13-01").is_err());
        assert!(NaiveDate::parse("2025-1-1").is_err());
        assert!(NaiveDate::parse("not-a-date").is_err());

        let empty = DateRange::parse(None, Some("  ")).unwrap();
        assert!(empty.is_empty());

        let err = DateRange::parse(Some("2026-05-10"), Some("2026-05-09")).unwrap_err();
        assert!(err.contains("after"));
    }

    #[test]
    fn date_range_filters_multi_day_inclusively() {
        let d1 = NaiveDate::parse("2026-06-10").unwrap();
        let d2 = NaiveDate::parse("2026-06-12").unwrap();
        let d3 = NaiveDate::parse("2026-06-13").unwrap();

        let before = make_dated_event(d1.local_start_ms().saturating_sub(1), "codex", "p1");
        let on_d1 = make_dated_event(d1.local_start_ms() + 3_600_000, "codex", "p1");
        let on_d2 = make_dated_event(d2.local_end_ms() - 1_000, "claude-code", "p2");
        let after = make_dated_event(d3.local_start_ms(), "codex", "p1");

        let range = DateRange::new(Some(d1), Some(d2)).unwrap();
        let snap = aggregate_with_date_range(
            &[before, on_d1, on_d2, after],
            TimeWindow::H24,
            range,
            None,
            None,
            Vec::new(),
            d3.local_end_ms(),
            0,
        );

        assert_eq!(snap.window, "custom");
        assert_eq!(snap.from_date.as_deref(), Some("2026-06-10"));
        assert_eq!(snap.to_date.as_deref(), Some("2026-06-12"));
        assert_eq!(snap.total_ledger_events, 4);
        assert_eq!(snap.filtered_events, 2);
        assert_eq!(snap.totals.events, 2);
        assert_eq!(snap.totals.commands, 4);
        assert_eq!(snap.totals.bytes_saved, 1500);
        assert_eq!(snap.buckets.len(), 3);
        assert_eq!(snap.buckets[0].events, 1);
        assert_eq!(snap.buckets[2].events, 1);
    }

    #[test]
    fn date_range_single_day_and_local_boundaries() {
        let day = NaiveDate::parse("2026-03-15").unwrap();
        let start_ms = day.local_start_ms();
        let end_ms = day.local_end_ms();
        assert!(end_ms > start_ms);
        assert!(end_ms - start_ms >= 23 * 3_600_000);
        assert!(end_ms - start_ms <= 25 * 3_600_000);

        let just_before = make_dated_event(start_ms.saturating_sub(1), "antigravity", "p");
        let exact_start = make_dated_event(start_ms, "antigravity", "p");
        let exact_end = make_dated_event(end_ms, "antigravity", "p");
        let just_after = make_dated_event(end_ms + 1, "antigravity", "p");

        let range = DateRange::new(Some(day), Some(day)).unwrap();
        let snap = aggregate_with_date_range(
            &[just_before, exact_start, exact_end, just_after],
            TimeWindow::H24,
            range,
            None,
            None,
            Vec::new(),
            end_ms + 10_000,
            0,
        );

        assert_eq!(snap.filtered_events, 2);
        assert_eq!(snap.totals.events, 2);
        assert_eq!(snap.buckets.len(), 24);
        assert_eq!(snap.buckets[0].events, 1);
        assert_eq!(snap.buckets[23].events, 1);
    }
}
