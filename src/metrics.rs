use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::install::AgentStatus;
use crate::output::FormattedOutput;
use crate::shell::{BatchJob, BatchOutput, RunOutput};

const SCHEMA_VERSION: u8 = 1;
const MAX_LEDGER_BYTES: u64 = 8 * 1024 * 1024;
const ROTATE_KEEP_LINES: usize = 2_000;
const HOST_SPILL_CUTOFF_BYTES: u64 = 10_000;
const LOOP_WINDOW_MS: u64 = 5 * 60 * 1_000;
const METRICS_QUEUE_CAPACITY: usize = 256;

static ROTATE_TICK: AtomicU64 = AtomicU64::new(0);
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardSnapshot {
    pub window: &'static str,
    pub now_ms: u64,
    pub client_filter: Option<String>,
    pub project_filter: Option<String>,
    pub total_ledger_events: u64,
    pub filtered_events: u64,
    pub latest_ts: u64,
    pub available_clients: Vec<String>,
    pub available_projects: Vec<String>,
    pub totals: MeasuredTotals,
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
    match std::env::var("FASTSH_NO_METRICS") {
        Ok(v) => {
            let t = v.trim().to_ascii_lowercase();
            !(t == "1" || t == "true" || t == "yes")
        }
        Err(_) => true,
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
    Flush(mpsc::SyncSender<()>),
}

struct WriterState {
    tx: Option<mpsc::SyncSender<WriterCommand>>,
    handle: Option<thread::JoinHandle<()>>,
    closed: bool,
}

/// Bounded background writer that keeps metrics disk I/O and ledger rotation off Tokio workers.
pub struct MetricsWriter {
    state: Mutex<WriterState>,
    capacity: usize,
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

    fn with_capacity(capacity: usize) -> Self {
        Self {
            state: Mutex::new(WriterState {
                tx: None,
                handle: None,
                closed: false,
            }),
            capacity: capacity.max(1),
        }
    }

    pub fn record(&self, event: MetricEvent) -> bool {
        if !metrics_enabled() {
            return false;
        }
        self.enqueue_to_path(metrics_path(), event)
    }

    pub fn enqueue_to_path(&self, path: PathBuf, event: MetricEvent) -> bool {
        let mut state = self.state.lock();
        if state.closed {
            return false;
        }
        if state.tx.is_none() {
            let (tx, rx) = mpsc::sync_channel::<WriterCommand>(self.capacity);
            let Ok(handle) = thread::Builder::new()
                .name("fastsh-metrics".to_string())
                .spawn(move || run_writer_loop(rx))
            else {
                return false;
            };
            state.tx = Some(tx);
            state.handle = Some(handle);
        }
        let Some(tx) = state.tx.as_ref() else {
            return false;
        };
        tx.try_send(WriterCommand::Record {
            path,
            event: Box::new(event),
        })
        .is_ok()
    }

    #[cfg(test)]
    fn flush(&self, timeout: std::time::Duration) -> bool {
        let tx = {
            let state = self.state.lock();
            if state.closed {
                return true;
            }
            state.tx.clone()
        };
        let Some(tx) = tx else {
            return true;
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        if tx.send(WriterCommand::Flush(ack_tx)).is_err() {
            return false;
        }
        ack_rx.recv_timeout(timeout).is_ok()
    }

    pub fn shutdown(&self) {
        let (tx, handle) = {
            let mut state = self.state.lock();
            state.closed = true;
            (state.tx.take(), state.handle.take())
        };
        drop(tx);
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

impl Drop for MetricsWriter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_writer_loop(rx: mpsc::Receiver<WriterCommand>) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            WriterCommand::Record { path, event } => {
                record_event_to_path(&path, &event);
            }
            #[cfg(test)]
            WriterCommand::Flush(ack) => {
                let _ = ack.send(());
            }
        }
    }
}

pub fn record_event_to_path(path: &Path, event: &MetricEvent) {
    let Ok(mut line) = serde_json::to_string(event) else {
        return;
    };
    line.push('\n');
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(line.as_bytes());
    }
    if ROTATE_TICK.fetch_add(1, Ordering::Relaxed).is_multiple_of(64) {
        maybe_rotate_ledger(path);
    }
}

fn maybe_rotate_ledger(path: &Path) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.len() <= MAX_LEDGER_BYTES {
        return;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let valid_lines: Vec<&str> = raw
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && serde_json::from_str::<MetricEvent>(t).is_ok()
        })
        .collect();
    if valid_lines.len() <= ROTATE_KEEP_LINES {
        return;
    }
    let start = valid_lines.len() - ROTATE_KEEP_LINES;
    let mut trimmed = valid_lines[start..].join("\n");
    trimmed.push('\n');

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(
        "metrics.jsonl.tmp.{}.{seq}",
        std::process::id()
    ));
    if fs::write(&tmp_path, trimmed.as_bytes()).is_ok() && fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
}

pub fn read_events_from_path(path: &Path) -> Vec<MetricEvent> {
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

pub fn reset_metrics_at_path(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => fs::write(path, b"").map_err(|e| format!("failed to clear ledger: {e}")),
    }
}

pub fn resolve_mcp_client(raw: &str) -> String {
    resolve_mcp_client_with_env(raw, std::env::vars())
}

fn resolve_mcp_client_with_env(
    raw: &str,
    envs: impl IntoIterator<Item = (String, String)>,
) -> String {
    let norm = normalize_client(raw);
    if norm != "other" {
        return norm;
    }
    let vars: Vec<(String, String)> = envs.into_iter().collect();
    let has_prefix = |prefix: &str| {
        vars.iter()
            .any(|(k, _)| k.to_ascii_uppercase().starts_with(prefix))
    };
    if has_prefix("AGY_")
        || has_prefix("ANTIGRAVITY_")
        || vars.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("CHROME_DEVTOOLS_MCP_JS")
                && v.to_ascii_lowercase().contains("antigravity")
        })
    {
        return "antigravity".to_string();
    }
    if has_prefix("CLAUDE_CODE_")
        || vars
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("CLAUDECODE") && v == "1")
    {
        return "claude-code".to_string();
    }
    if has_prefix("CURSOR_") {
        return "cursor".to_string();
    }
    if has_prefix("WINDSURF_") || has_prefix("CODEIUM_") {
        return "windsurf".to_string();
    }
    if has_prefix("CODEX_") {
        return "codex".to_string();
    }
    if has_prefix("ZCODE_") {
        return "zcode".to_string();
    }
    if has_prefix("DSH_") {
        return "dsh".to_string();
    }
    if has_prefix("GROK_") {
        return "grok".to_string();
    }
    if has_prefix("HERMES_") {
        return "hermes".to_string();
    }
    if has_prefix("OPENCODE_") {
        return "opencode".to_string();
    }
    if has_prefix("MUSE_") {
        return "muse".to_string();
    }
    if vars.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("PI_CODING_AGENT") && !v.trim().is_empty() && v.trim() != "0"
    }) || has_prefix("PI_SESSION_")
    {
        return "pi".to_string();
    }
    "other".to_string()
}

pub fn normalize_client(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() {
        return "other".to_string();
    }
    if low == "cli" || low == "fastsh-cli" {
        return "cli".to_string();
    }
    if low.contains("antigravity") || low == "agy" || low.contains("gemini") {
        return "antigravity".to_string();
    }
    if low.contains("claude-code") || low.contains("claude code") {
        return "claude-code".to_string();
    }
    if low.contains("claude") {
        return "claude-desktop".to_string();
    }
    if low.contains("cursor") {
        return "cursor".to_string();
    }
    if low.contains("windsurf") || low.contains("codeium") {
        return "windsurf".to_string();
    }
    if low.contains("codex") {
        return "codex".to_string();
    }
    if low.contains("zcode") {
        return "zcode".to_string();
    }
    if low == "dsh"
        || low.starts_with("dsh-")
        || low.starts_with("dsh_")
        || low.contains("deepseek harness")
        || low.contains("deepseek-harness")
    {
        return "dsh".to_string();
    }
    if low.contains("grok") {
        return "grok".to_string();
    }
    if low.contains("hermes") {
        return "hermes".to_string();
    }
    if low.contains("opencode") {
        return "opencode".to_string();
    }
    if low == "muse"
        || low.starts_with("muse-")
        || low.starts_with("muse_")
        || low.contains("muse code")
    {
        return "muse".to_string();
    }
    if low == "pi"
        || low.starts_with("pi-")
        || low.starts_with("pi_")
        || low.contains("pi coding agent")
    {
        return "pi".to_string();
    }
    "other".to_string()
}

fn client_display_name(id: &str) -> String {
    match id {
        "antigravity" => "Antigravity".to_string(),
        "claude-code" => "Claude Code".to_string(),
        "claude-desktop" => "Claude Desktop".to_string(),
        "cursor" => "Cursor".to_string(),
        "windsurf" => "Windsurf".to_string(),
        "codex" => "Codex CLI".to_string(),
        "zcode" => "ZCode".to_string(),
        "dsh" => "DSH".to_string(),
        "grok" => "Grok".to_string(),
        "hermes" => "Hermes".to_string(),
        "opencode" => "OpenCode".to_string(),
        "muse" => "Muse".to_string(),
        "pi" => "Pi".to_string(),
        "cli" => "CLI".to_string(),
        _ => "Other".to_string(),
    }
}

pub fn sanitize_project(cwd: Option<&str>) -> String {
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

fn clean_verb(raw: &str) -> Option<String> {
    let stripped_quotes = raw.trim_matches(['"', '\'', '`', '(', ')', '{', '}']);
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
    } else {
        Some(clean)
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
        for tok in split_unquoted_tokens(&seg) {
            if tok == "!" || tok == "(" || tok == "{" || tok == "&" || is_env_assignment_tok(&tok) {
                continue;
            }
            if matches!(tok.as_str(), "if" | "then" | "else" | "do" | "time" | "command") {
                continue;
            }
            if let Some(verb) = clean_verb(&tok) {
                if seen.insert(verb.clone()) {
                    out.push(verb);
                    if out.len() >= 4 {
                        return out;
                    }
                }
            }
            break;
        }
    }
    out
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
    let slowest_op = ops.first().cloned();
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
        failed: u32::from(out.exit_code != 0 || out.timed_out),
        timed_out: u32::from(out.timed_out),
        reaped: out.reaped_helpers as u32,
        dag: false,
        web_hits,
        web_cached: out.web_cached_hits as u32,
        effective_raw_b,
        web_raw_b,
        sent_b,
        spilled: formatted.spilled,
        host_spill_risk: sent_b > HOST_SPILL_CUTOFF_BYTES,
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
                let is_fail = o.exit_code != 0 || o.timed_out;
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
                    slowest_op = job_ops.first().cloned().or(slowest_op);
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
        host_spill_risk: sent_b > HOST_SPILL_CUTOFF_BYTES,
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
        builtin: 1,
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
        host_spill_risk: sent_b > HOST_SPILL_CUTOFF_BYTES,
        ms: elapsed_ms,
        slowest_ms: elapsed_ms,
        slowest_op: Some(op),
    }
}

pub fn aggregate(
    events: &[MetricEvent],
    window: TimeWindow,
    client_filter: Option<&str>,
    project_filter: Option<&str>,
    agents: Vec<AgentStatus>,
    now_ms: u64,
) -> DashboardSnapshot {
    let cutoff = match window {
        TimeWindow::H24 => now_ms.saturating_sub(24 * 60 * 60 * 1_000),
        TimeWindow::D7 => now_ms.saturating_sub(7 * 24 * 60 * 60 * 1_000),
        TimeWindow::All => 0,
    };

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
        .filter(|e| window == TimeWindow::All || e.ts >= cutoff)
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
        let ev_web_trimmed = e.web_raw_b.saturating_sub(e.sent_b).min(ev_saved);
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
    totals.est_tokens_saved = totals.bytes_saved / 4;

    if !latencies.is_empty() {
        latencies.sort_unstable();
        totals.median_ms = latencies[latencies.len() / 2];
        let p95_idx = (latencies.len() * 95)
            .div_ceil(100)
            .saturating_sub(1)
            .min(latencies.len() - 1);
        totals.p95_ms = latencies[p95_idx].max(totals.median_ms);
    }

    // Rolling time buckets
    let buckets = build_buckets(&filtered, window, now_ms);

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

    let alerts = detect_alerts(
        events,
        &filtered,
        &totals,
        &agents,
        c_filter.is_some() || p_filter.is_some(),
    );

    let mut recent: Vec<MetricEvent> = filtered.iter().copied().cloned().collect();
    recent.sort_by_key(|a| std::cmp::Reverse(a.ts));
    recent.truncate(50);

    DashboardSnapshot {
        window: window.label(),
        now_ms,
        client_filter: c_filter,
        project_filter: p_filter,
        total_ledger_events: events.len() as u64,
        filtered_events: filtered.len() as u64,
        latest_ts,
        available_clients,
        available_projects,
        totals,
        buckets,
        agents,
        by_client,
        by_project,
        alerts,
        recent,
    }
}

fn build_buckets(events: &[&MetricEvent], window: TimeWindow, now_ms: u64) -> Vec<TimeBucket> {
    let (count, span_ms, start_ms) = match window {
        TimeWindow::H24 => {
            let hour = 60 * 60 * 1_000u64;
            (24usize, hour, now_ms.saturating_sub(24 * hour))
        }
        TimeWindow::D7 => {
            let day = 24 * 60 * 60 * 1_000u64;
            (7usize, day, now_ms.saturating_sub(7 * day))
        }
        TimeWindow::All => {
            let min_ts = events.iter().map(|e| e.ts).min().unwrap_or(now_ms);
            let total_span = now_ms.saturating_sub(min_ts).max(24 * 60 * 60 * 1_000);
            let n = 14usize;
            let step = (total_span / n as u64).max(1);
            (n, step, now_ms.saturating_sub(step * n as u64))
        }
    };

    let mut buckets: Vec<TimeBucket> = (0..count)
        .map(|i| {
            let s = start_ms + (i as u64) * span_ms;
            let e = if i + 1 == count { now_ms.max(s + span_ms) } else { s + span_ms };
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
    totals: &MeasuredTotals,
    agents: &[AgentStatus],
    has_active_filter: bool,
) -> Vec<DiagnosticAlert> {
    let mut alerts = Vec::new();

    // 1. Failing command retry loops (>= 3 identical failing op_sig within 5 minutes)
    let mut fail_groups: HashMap<&str, Vec<&MetricEvent>> = HashMap::new();
    for e in filtered {
        if e.failed > 0 && !e.op_sig.is_empty() {
            fail_groups.entry(&e.op_sig).or_default().push(e);
        }
    }
    let mut seen_loop_sigs: HashSet<String> = HashSet::new();
    for (sig, mut list) in fail_groups {
        if list.len() < 3 {
            continue;
        }
        list.sort_by_key(|e| e.ts);
        let mut left = 0usize;
        for right in 0..list.len() {
            while list[right].ts.saturating_sub(list[left].ts) > LOOP_WINDOW_MS {
                left += 1;
            }
            let streak = right - left + 1;
            if streak >= 3 && seen_loop_sigs.insert(sig.to_string()) {
                let sample = list[right];
                let verbs = if sample.ops.is_empty() {
                    "command".to_string()
                } else {
                    sample.ops.join(", ")
                };
                alerts.push(DiagnosticAlert {
                    severity: "error",
                    kind: "failure_loop",
                    title: format!("Repeat failure loop ({streak}x in 5m)"),
                    detail: format!(
                        "{} failed {}x running `{verbs}` in {} (sig {}).",
                        client_display_name(&sample.client),
                        list.len(),
                        sample.project,
                        &sig[..sig.len().min(6)]
                    ),
                    client: Some(sample.client.clone()),
                    project: Some(sample.project.clone()),
                });
                break;
            }
        }
    }

    // 2. Host inline spill risks (>10,000 B returned, flagging Antigravity cutoff)
    let agy_risk_count = filtered
        .iter()
        .filter(|e| e.host_spill_risk && e.client == "antigravity")
        .count();
    let other_risk_count = filtered
        .iter()
        .filter(|e| e.host_spill_risk && e.client != "antigravity")
        .count();
    if agy_risk_count > 0 {
        let sample = filtered
            .iter()
            .rfind(|e| e.host_spill_risk && e.client == "antigravity")
            .unwrap();
        alerts.push(DiagnosticAlert {
            severity: "warn",
            kind: "host_spill_risk",
            title: format!("Antigravity >10 KB spill risk ({agy_risk_count}x)"),
            detail: format!(
                "Output exceeded 10,000 B (up to {}). Use `run_batch` (8.8 KB cap) or `--query`/`--lines` to avoid host file spills.",
                fmt_bytes(sample.sent_b)
            ),
            client: Some("antigravity".to_string()),
            project: Some(sample.project.clone()),
        });
    } else if other_risk_count > 0 {
        alerts.push(DiagnosticAlert {
            severity: "warn",
            kind: "host_spill_risk",
            title: format!("Large >10 KB payloads ({other_risk_count}x)"),
            detail: "Payloads over 10,000 B can trigger host context spills. Pass tighter `max_output_bytes` or `fetch --query`.".to_string(),
            client: None,
            project: None,
        });
    }

    // 3. External fallback drag (>35% external spawns with >= 10 commands)
    let total_mode = totals.builtin_jobs + totals.external_jobs;
    if total_mode >= 10 && totals.external_jobs * 100 / total_mode > 35 {
        let mut ext_ops: HashMap<&str, u64> = HashMap::new();
        for e in filtered {
            if e.external > 0 {
                if let Some(op) = e.slowest_op.as_deref() {
                    *ext_ops.entry(op).or_insert(0) += e.slowest_ms.max(1);
                }
            }
        }
        let top_ext = ext_ops
            .into_iter()
            .max_by_key(|(_, ms)| *ms)
            .map(|(op, _)| op.to_string())
            .unwrap_or_else(|| "external tools".to_string());
        let ext_pct = (totals.external_jobs * 100) / total_mode;
        alerts.push(DiagnosticAlert {
            severity: "warn",
            kind: "external_drag",
            title: format!("High external process ratio ({ext_pct}%)"),
            detail: format!(
                "{} external spawns (heaviest: `{top_ext}`). Swap simple searches/reads to built-ins (`rg`, `fd`, `awk`, `jq`, `slice`) where possible.",
                totals.external_jobs
            ),
            client: None,
            project: None,
        });
    }

    // 4. Configured-but-idle agents (never observed in ledger across all history)
    if !has_active_filter {
        let seen_clients: HashSet<&str> = all_events.iter().map(|e| e.client.as_str()).collect();
        for a in agents {
            if a.configured && !seen_clients.contains(a.id) {
                alerts.push(DiagnosticAlert {
                    severity: "info",
                    kind: "configured_idle",
                    title: format!("{} configured — awaiting first call", a.name),
                    detail: "MCP config detected, zero calls recorded yet. Reload MCP or restart that client if you expected live traffic.".to_string(),
                    client: Some(a.id.to_string()),
                    project: None,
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

pub fn format_stats_cli(snap: &DashboardSnapshot) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "fastsh stats ({}) — MEASURED ledger + config check\n",
        snap.window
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
                "Safety & Health [MEASURED]:  {} failed · {} reaped orphans · {} fastsh spills · {} >10KB payloads\n",
                t.failed_jobs, t.reaped_helpers, t.spills, t.host_spill_risks
            ));
        }

        // Honest ESTIMATE line with transparent assumptions
        let est_spawn_s = (t.builtin_jobs as f64) * 0.25;
        let est_turn_s = (t.turns_avoided as f64) * 2.5;
        let est_mins = (est_spawn_s + est_turn_s) / 60.0;
        let est_dollars_sonnet = (t.est_tokens_saved as f64 / 1_000_000.0) * 3.0;
        out.push_str(&format!(
            "Savings         [ESTIMATED]: ~{:.1}m agent wait saved · ~${:.2} input-token spend (@ $3/M, 250ms/spawn, 2.5s/turn)\n",
            est_mins, est_dollars_sonnet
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

        let dsh_env = vec![("DSH_HOME".to_string(), "C:\\Users\\demo\\.dsh".to_string())];
        assert_eq!(resolve_mcp_client_with_env("", dsh_env), "dsh");

        assert_eq!(normalize_client("grok-cli"), "grok");
        assert_eq!(normalize_client("hermes-agent"), "hermes");
        assert_eq!(client_display_name("grok"), "Grok");
        assert_eq!(client_display_name("hermes"), "Hermes");

        let grok_env = vec![("GROK_MODEL".to_string(), "grok-3".to_string())];
        assert_eq!(resolve_mcp_client_with_env("", grok_env), "grok");

        let hermes_env = vec![("HERMES_HOME".to_string(), "C:\\Users\\demo\\.hermes".to_string())];
        assert_eq!(resolve_mcp_client_with_env("", hermes_env), "hermes");

        assert_eq!(normalize_client("opencode-cli"), "opencode");
        assert_eq!(normalize_client("muse"), "muse");
        assert_eq!(normalize_client("Muse Code"), "muse");
        assert_eq!(normalize_client("amusement"), "other");
        assert_eq!(client_display_name("opencode"), "OpenCode");
        assert_eq!(client_display_name("muse"), "Muse");

        let oc_env = vec![("OPENCODE_CONFIG".to_string(), "C:\\cfg".to_string())];
        assert_eq!(resolve_mcp_client_with_env("", oc_env), "opencode");

        let muse_env = vec![("MUSE_HOME".to_string(), "C:\\Users\\demo\\.muse".to_string())];
        assert_eq!(resolve_mcp_client_with_env("", muse_env), "muse");

        assert_eq!(normalize_client("pi"), "pi");
        assert_eq!(normalize_client("pi-coding-agent"), "pi");
        assert_eq!(normalize_client("Pi"), "pi");
        assert_eq!(normalize_client("pilot"), "other");
        assert_eq!(client_display_name("pi"), "Pi");

        let pi_env = vec![("PI_CODING_AGENT".to_string(), "true".to_string())];
        assert_eq!(resolve_mcp_client_with_env("", pi_env), "pi");
        let pi_session_env = vec![("PI_SESSION_ID".to_string(), "abc".to_string())];
        assert_eq!(resolve_mcp_client_with_env("generic-host", pi_session_env), "pi");
        let pi_dir_only = vec![(
            "PI_CODING_AGENT_DIR".to_string(),
            "C:\\Users\\demo\\.pi\\agent".to_string(),
        )];
        assert_eq!(resolve_mcp_client_with_env("", pi_dir_only), "other");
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
    fn metrics_writer_persists_events_in_order_across_flush_and_shutdown() {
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
        assert!(!writer.enqueue_to_path(tmp.clone(), base_ev));

        let final_events = read_events_from_path(&tmp);
        assert_eq!(final_events.len(), 15);
        for (idx, ev) in final_events.iter().enumerate() {
            assert_eq!(ev.ts, 1_700_000_000_000 + idx as u64);
        }
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn metrics_writer_bounds_queue_and_drops_cleanly_when_unused() {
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

        let writer = MetricsWriter::with_capacity(2);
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
        assert!(accepted >= 2);
        let _ = fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn metrics_writer_rotates_large_ledger_off_tokio_worker() {
        let tmp = std::env::temp_dir().join(format!(
            "fastsh-metrics-writer-rotate-{}.jsonl",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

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
        let mut seed = String::with_capacity(target_lines * sample_line.len());
        for _ in 0..target_lines {
            seed.push_str(&sample_line);
        }
        fs::write(&tmp, seed.as_bytes()).unwrap();
        assert!(fs::metadata(&tmp).unwrap().len() > MAX_LEDGER_BYTES);

        let writer = std::sync::Arc::new(MetricsWriter::new());
        for i in 0..128u64 {
            let mut ev = sample_ev.clone();
            ev.ts += i;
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
        let _ = fs::remove_file(&tmp);
    }
}
