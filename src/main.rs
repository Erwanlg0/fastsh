mod agents;
mod args;
mod atomic_fs;
mod builtins_code;
mod builtins_text;
mod diff;
mod digest;
mod encoding;
mod handover;
mod hash_ops;
mod install;
mod jq;
mod ledger;
mod memory;
mod metrics;
mod output;
mod printf;
mod runner_win;
mod session;
mod shell;
mod trigram_index;
mod ui;
mod update;
mod web;
mod workspace_cache;

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig};
use rmcp::{schemars, tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler, ServiceExt};
use serde::Deserialize;

use handover::HostDeadline;
use session::SessionManager;
use shell::BatchJob;

#[derive(Parser)]
#[command(name = "fastsh", version, about = "Fast native Windows 11 command runner & MCP server")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a single POSIX/bash command in-process (or isolated external process)
    Run {
        /// Command string to execute
        cmd: String,
        /// Working directory (accepts /f/..., F:/..., F:\...)
        #[arg(long)]
        cwd: Option<String>,
        /// Timeout in milliseconds
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Suppress the timing footnote (also honors FASTSH_QUIET=1)
        #[arg(short = 'q', long)]
        quiet: bool,
        /// Print one JSON object with stdout, stderr and exit_code instead of the plain output
        #[arg(long)]
        json: bool,
        /// Force forwarding stdin into the command even when stdin is not a file/pipe
        #[arg(long, conflicts_with = "no_stdin")]
        stdin: bool,
        /// Disable automatic stdin forwarding (wire command stdin to NUL)
        #[arg(long, conflicts_with = "stdin")]
        no_stdin: bool,
    },
    /// Run multiple independent commands in parallel across CPU threads
    Batch {
        /// Commands to run in parallel
        cmds: Vec<String>,
        /// Default working directory for all jobs
        #[arg(long)]
        cwd: Option<String>,
        /// Maximum parallel concurrency (default: CPU count, capped at 32)
        #[arg(long)]
        max_concurrency: Option<usize>,
        /// Default per-job timeout in milliseconds
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Read JSON array of strings or {cmd, cwd?, timeout_ms?} objects from stdin
        #[arg(long)]
        stdin: bool,
        /// Print one JSON object with the result of every command
        #[arg(long)]
        json: bool,
    },
    /// Run 1-second latency profiler and Windows 11 Dev Drive check
    Doctor {
        /// Output structured JSON instead of human-readable text (omits personal paths)
        #[arg(long)]
        json: bool,
    },
    /// Auto-configure fastsh for installed AI coding agents
    Install {
        /// Preview detected agents and target config paths without modifying files
        #[arg(long)]
        dry_run: bool,
        /// Optional safety fence directory passed as `--root` in generated MCP configs
        #[arg(long)]
        root: Option<String>,
        /// Also write concise fastsh usage rules and enforcement hooks for detected agents
        #[arg(long)]
        with_rules: bool,
        /// Skip installing PreToolUse enforcement hooks when using --with-rules
        #[arg(long)]
        no_hooks: bool,
        /// Only configure these agents (comma-separated ids, e.g. claude-code,zcode)
        #[arg(long, value_delimiter = ',')]
        only: Option<Vec<String>>,
        /// Target a specific profile for profile-based agents such as DSH (overrides DSH_PROFILE)
        #[arg(long)]
        profile: Option<String>,
        /// Use the current executable in-place instead of copying to %LOCALAPPDATA%\fastsh\fastsh.exe
        #[arg(long, conflicts_with = "binary")]
        no_copy: bool,
        /// Register an explicit existing fastsh executable path instead of copying to %LOCALAPPDATA%\fastsh\fastsh.exe
        #[arg(long, value_name = "PATH", conflicts_with = "no_copy")]
        binary: Option<String>,
        /// Write only the binary, rules and hooks; leave every MCP config alone (for MCP hubs)
        #[arg(long)]
        no_mcp: bool,
    },
    /// Remove fastsh from detected AI coding agent configs
    Uninstall {
        /// Preview changes without modifying files
        #[arg(long)]
        dry_run: bool,
    },
    /// Evaluate a PreToolUse hook payload from stdin for antigravity, claude-code, zcode, atomcode, or opencode
    Hook {
        /// Target agent host: antigravity, claude-code, zcode, atomcode, or opencode
        host: String,
    },
    /// Start MCP stdio server
    Mcp {
        /// Restrict file mutations and cwd inside this root directory (also reads FASTSH_ROOT)
        #[arg(long)]
        root: Option<String>,
    },
    /// Print instant measured efficiency & health summary from local usage history
    Stats {
        /// Rolling window: 24h, 7d, or all
        #[arg(long, default_value = "24h")]
        window: String,
        /// Filter events from this local date (YYYY-MM-DD, inclusive)
        #[arg(long, value_name = "YYYY-MM-DD")]
        from: Option<String>,
        /// Filter events up to this local date (YYYY-MM-DD, inclusive)
        #[arg(long, value_name = "YYYY-MM-DD")]
        to: Option<String>,
        /// Output machine-readable JSON snapshot
        #[arg(long)]
        json: bool,
    },
    /// Launch local zero-dependency web dashboard on 127.0.0.1
    Ui {
        /// Port to bind on 127.0.0.1 (0 picks an ephemeral port)
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Print URL instead of opening the browser
        #[arg(long)]
        no_open: bool,
        /// Open in regular browser tab instead of compact app window
        #[arg(long)]
        browser: bool,
        /// Initial start date filter (YYYY-MM-DD, inclusive)
        #[arg(long, value_name = "YYYY-MM-DD")]
        from: Option<String>,
        /// Initial end date filter (YYYY-MM-DD, inclusive)
        #[arg(long, value_name = "YYYY-MM-DD")]
        to: Option<String>,
    },
    /// Check for or install the latest verified GitHub release of fastsh
    Update {
        /// Only check whether a newer release is available without modifying the binary
        #[arg(long)]
        check: bool,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StdinBatchItem {
    Cmd(String),
    Obj {
        cmd: String,
        cwd: Option<String>,
        timeout_ms: Option<u64>,
    },
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RunArgs {
    /// POSIX/bash command or multi-line script (/f/... and F:\... paths both work)
    #[serde(alias = "command", alias = "CommandLine")]
    cmd: String,
    /// Optional working directory (accepts /f/..., F:/..., or F:\...)
    cwd: Option<String>,
    /// Optional timeout in milliseconds for the command itself (the MCP client may end the call sooner; use `session` for work that may pass 2 minutes)
    timeout_ms: Option<u64>,
    /// Fold repetitive build/test chatter and duplicate lines (default false)
    compact: Option<bool>,
    /// Max response bytes before content-typed framing + %TEMP% spill (default 8800 on Antigravity/unknown, 16384 on Claude/Codex/Cursor; >9500 spills in Antigravity; 0 disables)
    max_output_bytes: Option<usize>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
struct BatchJobArg {
    /// Optional job ID for DAG dependencies (`$OUT_<id>` / `$FILE_<id>`)
    id: Option<String>,
    /// POSIX/bash command or multi-line script
    #[serde(alias = "command", alias = "CommandLine")]
    cmd: String,
    /// Optional working directory for this job (defaults to top-level `cwd`)
    cwd: Option<String>,
    /// Optional timeout in milliseconds for this job (defaults to top-level `timeout_ms`)
    timeout_ms: Option<u64>,
    /// Wait for these job IDs to succeed (`exit 0`) before starting
    after: Option<Vec<String>>,
    /// Wait for these job IDs to finish (any exit status) before starting
    after_any: Option<Vec<String>>,
    /// Best-effort body bytes after batch overhead. Zero or omitted uses the shared preview
    /// (up to 256 B per job). Previews can reduce reservations even when requests alone fit.
    /// Smaller needs go first, equal needs share evenly, and unused bytes are redistributed.
    /// A small positive request can show less than the default preview under pressure.
    reserve_output_bytes: Option<usize>,
}

/// Accepts either a command string or a `BatchJobArg` object inside `cmds` at runtime while
/// keeping the advertised JSON schema strictly `Vec<String>` (zero `anyOf`/`oneOf`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CmdOrJob {
    Cmd(String),
    Job(BatchJobArg),
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RunBatchArgs {
    /// Shorthand command strings sharing top-level `cwd` (use this or `jobs`)
    #[serde(default, alias = "commands", alias = "items")]
    #[schemars(with = "Option<Vec<String>>")]
    cmds: Option<Vec<CmdOrJob>>,
    /// Detailed job objects supporting per-job `cwd`, `reserve_output_bytes`, and DAG `id`/`after` dependencies
    jobs: Option<Vec<BatchJobArg>>,
    /// Default working directory for all jobs in this batch
    cwd: Option<String>,
    /// Default per-job timeout in milliseconds
    timeout_ms: Option<u64>,
    /// Maximum concurrent jobs (defaults to CPU count, up to 32)
    max_concurrency: Option<usize>,
    /// Total batch response byte cap (auto-sized to host client budget; 0 disables)
    max_output_bytes: Option<usize>,
    /// Fold repetitive build/test chatter and duplicate lines (default false)
    compact: Option<bool>,
    /// Skip unstarted non-`after_any` jobs on first failure; already-running jobs and `after_any` cleanup jobs continue (default false)
    fail_fast: Option<bool>,
}

fn session_action_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "enum": ["start", "read", "write", "kill", "list"],
        "description": "Session action: start, read, write, kill, or list"
    })
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SessionArgs {
    /// Session action: "start", "read", "write", "kill", or "list"
    #[schemars(schema_with = "session_action_schema")]
    action: String,
    /// Session ID returned by "start" (required for read, write, kill)
    #[serde(alias = "session_id")]
    id: Option<String>,
    /// Command to launch (required for "start")
    #[serde(alias = "command", alias = "CommandLine")]
    cmd: Option<String>,
    /// Optional working directory for "start"
    cwd: Option<String>,
    /// Text to send to stdin (required for "write")
    input: Option<String>,
    /// Optional wait time in milliseconds for "read" / "write" when buffer is empty (max 170000)
    wait_ms: Option<u64>,
    /// Wait until output matches this regex, `port:<N>` accepts TCP, or `@exit`: the process and its helpers have finished (start, read, write)
    wait_for: Option<String>,
    /// Max milliseconds to wait for `wait_for` (default 10000, max 170000)
    timeout_ms: Option<u64>,
    /// Max response bytes (default 8800 on Antigravity/unknown, 16384 on Claude/Codex/Cursor; 0 disables)
    max_output_bytes: Option<usize>,
}

/// Rewrites a generated input schema into the plain subset that strict function-calling
/// validators accept (#209): no `$schema`, `$defs`/`$ref`, nullable type arrays or Rust integer
/// formats. Optional fields stay optional, and an explicit `null` is still accepted as omitted.
fn plain_input_schema(schema: &rmcp::model::JsonObject) -> rmcp::model::JsonObject {
    use serde_json::Value;
    fn simplify(node: &mut Value, defs: &rmcp::model::JsonObject) {
        let Some(obj) = node.as_object_mut() else {
            return;
        };
        let target = obj.get("$ref").and_then(Value::as_str);
        let target = target
            .and_then(|r| defs.get(r.strip_prefix("#/$defs/")?))
            .cloned();
        if let Some(Value::Object(target)) = target {
            obj.remove("$ref");
            for (key, value) in target {
                // Keywords next to the reference are the more specific ones.
                obj.entry(key).or_insert(value);
            }
        }
        if let Some(Value::Array(types)) = obj.get_mut("type") {
            types.retain(|t| t != "null");
            if types.len() == 1 {
                let only = types.remove(0);
                obj.insert("type".into(), only);
            }
        }
        if obj
            .get("format")
            .and_then(Value::as_str)
            .is_some_and(|f| f.starts_with("uint"))
        {
            obj.remove("format");
        }
        // Only these hold schemas; a property may itself be called `type` or `format`.
        if let Some(Value::Object(properties)) = obj.get_mut("properties") {
            properties.values_mut().for_each(|p| simplify(p, defs));
        }
        if let Some(items) = obj.get_mut("items") {
            simplify(items, defs);
        }
    }
    let mut plain = schema.clone();
    for key in ["$schema", "title"] {
        plain.remove(key);
    }
    let defs = match plain.remove("$defs") {
        Some(Value::Object(defs)) => defs,
        _ => Default::default(),
    };
    let mut node = Value::Object(plain);
    simplify(&mut node, &defs);
    match node {
        Value::Object(plain) => plain,
        _ => unreachable!("simplify keeps objects"),
    }
}

#[derive(Clone)]
struct FastshMcp {
    tool_router: ToolRouter<Self>,
    sessions: Arc<SessionManager>,
    metrics_writer: Arc<metrics::MetricsWriter>,
    root: Option<PathBuf>,
    env_max_output_bytes: Option<usize>,
    client_name: Arc<OnceLock<String>>,
    budget_client_name: Arc<OnceLock<String>>,
    host_limit: Option<Duration>,
}

impl FastshMcp {
    fn new(root: Option<PathBuf>) -> Self {
        Self::with_metrics_writer(root, Arc::new(metrics::MetricsWriter::new()))
    }

    #[cfg(test)]
    fn with_metrics_path(root: Option<PathBuf>, metrics_path: PathBuf) -> Self {
        Self::with_metrics_writer(root, Arc::new(metrics::MetricsWriter::with_path(metrics_path)))
    }

    fn with_metrics_writer(root: Option<PathBuf>, metrics_writer: Arc<metrics::MetricsWriter>) -> Self {
        let mut tool_router = Self::tool_router();
        let mut always_load = rmcp::model::JsonObject::new();
        always_load.insert(
            "anthropic/alwaysLoad".to_string(),
            serde_json::Value::Bool(true),
        );
        for route in tool_router.map.values_mut() {
            route.attr = route
                .attr
                .clone()
                .with_meta(rmcp::model::MetaObject(always_load.clone()));
            route.attr.input_schema = Arc::new(plain_input_schema(&route.attr.input_schema));
        }
        Self {
            tool_router,
            sessions: Arc::new(SessionManager::new()),
            metrics_writer,
            root,
            env_max_output_bytes: output::env_max_output_bytes(),
            client_name: Arc::new(OnceLock::new()),
            budget_client_name: Arc::new(OnceLock::new()),
            host_limit: parse_host_limit(std::env::var(HOST_LIMIT_ENV).ok().as_deref()),
        }
    }

    fn default_run_cap_for_cmd(&self, client: &str, cmd: &str) -> usize {
        let all_exact = output::classify_command_codec(cmd).is_exact_read();
        output::plan_budget(
            client,
            output::ToolKind::Run,
            all_exact,
            None,
            self.env_max_output_bytes,
        )
    }

    fn default_batch_cap_for_jobs(&self, client: &str, jobs: &[BatchJob]) -> usize {
        let all_exact = !jobs.is_empty()
            && jobs
                .iter()
                .all(|j| output::classify_command_codec(&j.cmd).is_exact_read());
        output::plan_budget(
            client,
            output::ToolKind::Batch,
            all_exact,
            None,
            self.env_max_output_bytes,
        )
    }

    /// The deadline of a call that arrived at `t0`, with the sessions that take over what is
    /// still running then.
    fn host_deadline(&self, request_client: &str, t0: Instant) -> Option<HostDeadline> {
        self.host_cutoff(request_client, t0).map(|at| HostDeadline {
            at,
            sessions: self.sessions.clone(),
        })
    }

    /// Nobody learns the ids in the answer to a cancelled request, so its commands end here.
    async fn end_unannounced(&self, ids: Vec<String>) {
        let sessions = self.sessions.clone();
        let _ = tokio::task::spawn_blocking(move || {
            for id in ids {
                let _ = sessions.kill_cap(&id, None);
            }
        })
        .await;
    }

    /// When a call that arrived at `t0` must be answered. Only a client that names itself
    /// Antigravity, both on the connection and on the request, has a known limit.
    fn host_cutoff(&self, request_client: &str, t0: Instant) -> Option<Instant> {
        let limit = self.host_limit?;
        let connected = self.budget_client_name.get().map(String::as_str);
        (request_client == "antigravity" && connected == Some("antigravity"))
            .then(|| t0 + limit - HOST_LIMIT_RESERVE)
    }

    fn session_cap(&self, budget_client: &str, explicit: Option<usize>) -> usize {
        output::plan_budget(
            budget_client,
            output::ToolKind::Session,
            false,
            explicit,
            self.env_max_output_bytes,
        )
    }

    fn metrics_writer(&self) -> Arc<metrics::MetricsWriter> {
        self.metrics_writer.clone()
    }

    fn record_client_from_ctx(
        &self,
        ctx: &rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Option<String> {
        let info = ctx.client_info()?;
        let resolved = resolve_client_info(&info);
        let budget = resolve_budget_client_info(&info);
        let _ = self.client_name.set(resolved.clone());
        let _ = self.budget_client_name.set(budget);
        Some(resolved)
    }

    fn client_for(&self, ctx: &rmcp::service::RequestContext<rmcp::RoleServer>) -> String {
        if let Some(resolved) = self.record_client_from_ctx(ctx) {
            return resolved;
        }
        self.client_name
            .get()
            .cloned()
            .unwrap_or_else(|| metrics::resolve_mcp_client(""))
    }

    fn budget_client_for(&self, ctx: &rmcp::service::RequestContext<rmcp::RoleServer>) -> String {
        if let Some(info) = ctx.client_info() {
            let budget = resolve_budget_client_info(&info);
            let _ = self.budget_client_name.set(budget.clone());
            let _ = self.client_name.set(resolve_client_info(&info));
            return budget;
        }
        self.budget_client_name
            .get()
            .cloned()
            .unwrap_or_else(|| "other".to_string())
    }
}

fn explicit_client_from_info(info: &rmcp::model::Implementation) -> Option<String> {
    let by_name = metrics::normalize_client(&info.name);
    if crate::agents::client_is_known(&by_name) {
        return Some(by_name);
    }
    if let Some(title) = info.title.as_deref() {
        let by_title = metrics::normalize_client(title);
        if crate::agents::client_is_known(&by_title) {
            return Some(by_title);
        }
    }
    None
}

/// Resolves budget eligibility strictly from explicit MCP `clientInfo` recognition.
/// Ambient environment variables (e.g. `CODEX_THREAD_ID`) must never upgrade an
/// unrecognized client above the conservative 8,800 B default.
fn resolve_budget_client_info(info: &rmcp::model::Implementation) -> String {
    if let Some(c) = explicit_client_from_info(info) {
        return metrics::resolve_mcp_client(&c);
    }
    "other".to_string()
}

fn resolve_client_info(info: &rmcp::model::Implementation) -> String {
    if let Some(c) = explicit_client_from_info(info) {
        return metrics::resolve_mcp_client(&c);
    }
    let by_env = metrics::resolve_mcp_client("");
    if by_env != "other" {
        return by_env;
    }
    let by_name = metrics::normalize_client(&info.name);
    if by_name != "other" {
        return by_name;
    }
    info.title
        .as_deref()
        .map(metrics::normalize_client)
        .unwrap_or_else(|| "other".to_string())
}

/// The age in ms at which Antigravity drops a tool call and its output, when it differs from
/// `ANTIGRAVITY_CALL_LIMIT`. `0` means no limit. Read once when the MCP server starts.
const HOST_LIMIT_ENV: &str = "FASTSH_ANTIGRAVITY_CALL_LIMIT_MS";
/// Measured in December 2026: every call ends after exactly 3 minutes, with or without progress
/// notifications.
const ANTIGRAVITY_CALL_LIMIT: Duration = Duration::from_secs(180);
/// How long before that limit the call is answered, so the output can still be delivered.
const HOST_LIMIT_RESERVE: Duration = Duration::from_secs(5);
pub(crate) const HOST_STOPPED: &str = "stopped before the host deadline";
pub(crate) const HOST_NOT_STARTED: &str = "not started: host deadline reached";

fn parse_host_limit(raw: Option<&str>) -> Option<Duration> {
    let limit = raw
        .and_then(|raw| raw.trim().parse().ok())
        .map_or(ANTIGRAVITY_CALL_LIMIT, Duration::from_millis);
    (limit > HOST_LIMIT_RESERVE).then_some(limit)
}

/// The timeout that makes a command end by `cutoff`, and whether the cutoff decides it rather
/// than the caller's own timeout (which wins when both fall together).
pub(crate) fn timeout_before(
    cutoff: Option<Instant>,
    requested_ms: Option<u64>,
) -> (Option<u64>, bool) {
    let Some(cutoff) = cutoff else {
        return (requested_ms, false);
    };
    let left_ms = cutoff.saturating_duration_since(Instant::now()).as_millis() as u64;
    match requested_ms {
        Some(ms) if ms <= left_ms => (requested_ms, false),
        _ => (Some(left_ms), true),
    }
}

/// Labels a command that ended because of the host cutoff.
pub(crate) fn mark_host_stop(mut out: shell::RunOutput, by_host: bool) -> shell::RunOutput {
    if by_host && out.timed_out {
        out.hint = Some(match out.hint.take() {
            Some(hint) if !hint.is_empty() => format!("{HOST_STOPPED} · {hint}"),
            _ => HOST_STOPPED.to_string(),
        });
    }
    out
}

fn is_host_stop(out: &shell::RunOutput) -> bool {
    out.hint
        .as_deref()
        .is_some_and(|h| h.starts_with(HOST_STOPPED))
}

fn host_stop_notice(elapsed: Duration, detail: &str) -> String {
    format!(
        "Stopped before the host deadline, after {:.1} s{detail}. Partial output follows. Check side effects before retrying. Start long work with session(action=\"start\", cmd=...), then session(action=\"read\", id=..., wait_for=\"@exit\", timeout_ms=170000).\n",
        elapsed.as_secs_f64()
    )
}

/// How to go on with commands that are still running. `whose` names them.
fn still_running_notice(whose: &str, ids: &[&str]) -> String {
    let id = ids[0];
    let minutes = session::UNREAD_LIMIT.as_secs() / 60;
    format!(
        "NOT FINISHED: {whose}. Do not run it again, and start nothing that writes the same files before it ends. Output so far follows. Wait for the rest with session(action=\"read\", id=\"{id}\", wait_for=\"@exit\", timeout_ms=170000), or end it with action=\"kill\". Unread for {minutes} minutes, it ends.\n"
    )
}

fn batch_host_notice(
    results: &[Result<shell::RunOutput, String>],
    elapsed: Duration,
) -> Option<String> {
    let running: Vec<(usize, &str)> = results
        .iter()
        .enumerate()
        .filter_map(|(i, r)| Some((i + 1, handover::session_of(r.as_ref().ok()?)?)))
        .collect();
    let detail = batch_host_stop_detail(results);
    if running.is_empty() {
        return detail.map(|detail| host_stop_notice(elapsed, &detail));
    }
    let list: Vec<String> = running
        .iter()
        .map(|(job, id)| format!("#{job} as session {id}"))
        .collect();
    let ids: Vec<&str> = running.iter().map(|(_, id)| *id).collect();
    let whose = format!(
        "still running: {}{}",
        list.join(", "),
        detail.unwrap_or_default()
    );
    Some(still_running_notice(&whose, &ids))
}

fn batch_host_stop_detail(results: &[Result<shell::RunOutput, String>]) -> Option<String> {
    let numbers = |pick: &dyn Fn(&Result<shell::RunOutput, String>) -> bool| {
        let hits: Vec<String> = results
            .iter()
            .enumerate()
            .filter(|(_, r)| pick(r))
            .map(|(i, _)| format!("#{}", i + 1))
            .collect();
        hits
    };
    let stopped = numbers(&|r| r.as_ref().is_ok_and(is_host_stop));
    let not_started = numbers(&|r| r.as_ref().is_err_and(|e| e == HOST_NOT_STARTED));
    if stopped.is_empty() && not_started.is_empty() {
        return None;
    }
    let list = |label: &str, jobs: &[String]| match jobs.len() {
        0 => String::new(),
        n if n > 12 => format!(", {n} {label}"),
        n => format!(", {n} {label} ({})", jobs.join(" ")),
    };
    let running = numbers(&|r| r.as_ref().is_ok_and(|o| handover::session_of(o).is_some()));
    let rest = results.len() - stopped.len() - not_started.len() - running.len();
    Some(format!(
        " (jobs: {rest} ended on their own{}{})",
        list("stopped", &stopped),
        list("not started", &not_started)
    ))
}

/// Puts `notice` in front of a rendered result without exceeding the budget it was given.
fn render_with_notice(
    cap: usize,
    notice: Option<&str>,
    mut render: impl FnMut(usize) -> output::FormattedOutput,
) -> output::FormattedOutput {
    let Some(notice) = notice else {
        return output::render_within_wire(cap, render);
    };
    output::render_within_wire(cap, |budget| {
        let body_budget = match budget {
            0 => 0,
            b => b.saturating_sub(notice.len()).max(1),
        };
        let mut out = render(body_budget);
        out.text.insert_str(0, notice);
        out.text = output::cap_strict_envelope(out.text, budget);
        out.sent_bytes = out.text.len();
        out
    })
}

struct CancelBridgeGuard(Option<tokio::task::JoinHandle<()>>);

impl Drop for CancelBridgeGuard {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

fn link_mcp_cancel(ctx: &rmcp::service::RequestContext<rmcp::RoleServer>) -> (shell::CancelHandle, CancelBridgeGuard) {
    let cancel = shell::CancelHandle::new();
    if ctx.ct.is_cancelled() {
        cancel.cancel();
        return (cancel, CancelBridgeGuard(None));
    }
    let ct = ctx.ct.clone();
    let c = cancel.clone();
    let handle = tokio::spawn(async move {
        ct.cancelled().await;
        c.cancel();
    });
    (cancel, CancelBridgeGuard(Some(handle)))
}

/// How often a running `run`/`run_batch` call sends MCP progress notifications when the
/// request includes a `progressToken`. Clients with idle timeouts keep waiting while it ticks.
const PROGRESS_HEARTBEAT: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(200)
} else {
    std::time::Duration::from_secs(15)
};

fn start_progress_heartbeat(
    ctx: &rmcp::service::RequestContext<rmcp::RoleServer>,
) -> CancelBridgeGuard {
    let Some(token) = ctx.meta.get_progress_token() else {
        return CancelBridgeGuard(None);
    };
    let peer = ctx.peer.clone();
    let handle = tokio::spawn(async move {
        let t0 = Instant::now();
        let mut tick = tokio::time::interval_at(
            tokio::time::Instant::now() + PROGRESS_HEARTBEAT,
            PROGRESS_HEARTBEAT,
        );
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let secs = t0.elapsed().as_secs_f64();
            let note = rmcp::model::ProgressNotificationParam::new(token.clone(), secs)
                .with_message(format!("still running ({secs:.0}s)"));
            if peer.notify_progress(note).await.is_err() {
                break;
            }
        }
    });
    CancelBridgeGuard(Some(handle))
}

#[tool_router]
impl FastshMcp {
    #[tool(
        description = "Run a POSIX/bash command or multi-line script (loops, functions, heredocs) with fast built-ins (rg, grep, fd, find, ls, cat, head, tail, wc, sort, uniq, sed, diff, cut, tr, awk, jq, xargs, tee, nl, stat, du, outline, slice, fetch, websearch, mkdir, rm, cp, mv, fold, compact) and any Windows program, without orphan-pipe hangs. Use `session` for work that may pass 2 minutes."
    )]
    async fn run(
        &self,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
        Parameters(args): Parameters<RunArgs>,
    ) -> Result<CallToolResult, McpError> {
        let t0 = Instant::now();
        let compact = args.compact.unwrap_or(false);
        let client = self.client_for(&ctx);
        let budget_client = self.budget_client_for(&ctx);
        let cap = args
            .max_output_bytes
            .unwrap_or_else(|| self.default_run_cap_for_cmd(&budget_client, &args.cmd));
        let (cancel, _guard) = link_mcp_cancel(&ctx);
        let _progress = start_progress_heartbeat(&ctx);
        let res = match self.host_deadline(&budget_client, t0) {
            Some(host) => {
                let job = handover::Job {
                    cmd: args.cmd.clone(),
                    cwd: args.cwd.clone(),
                    timeout_ms: args.timeout_ms,
                    root: self.root.clone(),
                    env: Default::default(),
                    allowed_read_files: Vec::new(),
                    keep: None,
                };
                handover::run(job, Some(&cancel), &host).await
            }
            None => {
                shell::run_command_with_root_cancel(
                    &args.cmd,
                    args.cwd.as_deref(),
                    args.timeout_ms,
                    self.root.as_deref(),
                    Some(cancel),
                )
                .await
            }
        };
        match res {
            Ok(mut out) => {
                let session = handover::session_of(&out).map(str::to_string);
                if ctx.ct.is_cancelled() {
                    self.end_unannounced(session.iter().cloned().collect()).await;
                }
                metrics::attach_replaceable_hint(&mut out, &args.cmd);
                let still_running = session.as_deref().map(|id| {
                    let whose = format!(
                        "still running as session {id} after {:.1} s",
                        t0.elapsed().as_secs_f64()
                    );
                    still_running_notice(&whose, &[id])
                });
                let notice = still_running.or_else(|| is_host_stop(&out).then(|| {
                    let asked = args
                        .timeout_ms
                        .map(|ms| format!(" (requested timeout_ms was {ms})"))
                        .unwrap_or_default();
                    host_stop_notice(t0.elapsed(), &asked)
                }));
                let measured = render_with_notice(cap, notice.as_deref(), |b| {
                    output::format_capped_run_measured_for_cmd(&out, Some(&args.cmd), b, compact)
                });
                let mut ev = metrics::build_run_event(
                    &client,
                    "run",
                    &args.cmd,
                    args.cwd.as_deref(),
                    &out,
                    &measured,
                );
                if ctx.ct.is_cancelled() {
                    ev.mark_cancelled();
                }
                self.metrics_writer.record(ev);
                if session.is_some() || metrics::is_command_failure(&args.cmd, &out) {
                    Ok(CallToolResult::error(vec![ContentBlock::text(measured.text)]))
                } else {
                    Ok(CallToolResult::success(vec![ContentBlock::text(measured.text)]))
                }
            }
            Err(e) => {
                let elapsed = t0.elapsed();
                let raw_msg = format!("{e}\n[{}ms · error]", elapsed.as_millis());
                let msg = output::cap_strict_envelope(raw_msg, cap);
                let err_out = shell::RunOutput {
                    stdout: String::new(),
                    raw_stdout_bytes: None,
                    stderr: e.to_string(),
                    exit_code: 1,
                    elapsed_ms: elapsed.as_millis(),
                    elapsed_us: elapsed.as_micros(),
                    used_builtin: true,
                    used_external: false,
                    reaped_helpers: 0,
                    timed_out: false,
                    web_tag: None,
                    hint: None,
                    source_ref: None,
                    web_raw_bytes: 0,
                    web_hits: 0,
                    web_cached_hits: 0,
                };
                let measured = output::FormattedOutput {
                    text: msg.clone(),
                    raw_bytes: err_out.stderr.len(),
                    sent_bytes: msg.len(),
                    spilled: false,
                };
                let mut ev = metrics::build_run_event(
                    &client,
                    "run",
                    &args.cmd,
                    args.cwd.as_deref(),
                    &err_out,
                    &measured,
                );
                if ctx.ct.is_cancelled() {
                    ev.mark_cancelled();
                }
                self.metrics_writer.record(ev);
                Ok(CallToolResult::error(vec![ContentBlock::text(msg)]))
            }
        }
    }

    #[tool(description = "Run N commands in parallel (or DAG `after` order) using shorthand `cmds` + top-level `cwd` or `jobs` objects, enforcing a compact total response budget.")]
    async fn run_batch(
        &self,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
        Parameters(args): Parameters<RunBatchArgs>,
    ) -> Result<CallToolResult, McpError> {
        let t0 = Instant::now();
        let shorthand = args.cmds.into_iter().flatten().map(|entry| match entry {
            CmdOrJob::Cmd(cmd) => BatchJobArg {
                cmd,
                ..Default::default()
            },
            CmdOrJob::Job(job) => job,
        });
        let jobs: Vec<BatchJob> = shorthand
            .chain(args.jobs.into_iter().flatten())
            .map(|j| BatchJob {
                id: j.id,
                cmd: j.cmd,
                cwd: j.cwd.or_else(|| args.cwd.clone()),
                timeout_ms: j.timeout_ms.or(args.timeout_ms),
                after: j.after.unwrap_or_default(),
                after_any: j.after_any.unwrap_or_default(),
                reserve_output_bytes: j.reserve_output_bytes,
            })
            .collect();
        let compact = args.compact.unwrap_or(false);
        let fail_fast = args.fail_fast.unwrap_or(false);
        let client = self.client_for(&ctx);
        let budget_client = self.budget_client_for(&ctx);
        let budget = args
            .max_output_bytes
            .unwrap_or_else(|| self.default_batch_cap_for_jobs(&budget_client, &jobs));
        if jobs.is_empty() {
            let msg = output::cap_strict_envelope(
                "provide `cmds` or `jobs` (must not be empty)\n[0ms · error]".to_string(),
                budget,
            );
            return Ok(CallToolResult::error(vec![ContentBlock::text(msg)]));
        }
        let (cancel, _guard) = link_mcp_cancel(&ctx);
        let _progress = start_progress_heartbeat(&ctx);
        let mut batch_out = shell::run_batch_with_opts_cancel(
            jobs.clone(),
            args.max_concurrency,
            self.root.as_deref(),
            fail_fast,
            Some(cancel),
            self.host_deadline(&budget_client, t0),
        )
        .await;
        let notice =
            batch_host_notice(&batch_out.results, t0.elapsed()).filter(|_| !ctx.ct.is_cancelled());
        if ctx.ct.is_cancelled() {
            let running = batch_out.results.iter().flatten();
            let ids = running.filter_map(handover::session_of).map(str::to_string);
            self.end_unannounced(ids.collect()).await;
        }
        metrics::attach_replaceable_hints(&mut batch_out, &jobs);
        let measured = render_with_notice(budget, notice.as_deref(), |b| {
            output::format_budgeted_batch_measured(&batch_out, &jobs, b, compact)
        });
        let mut ev = metrics::build_batch_event(&client, "batch", &jobs, &batch_out, &measured);
        if ctx.ct.is_cancelled() {
            ev.mark_cancelled();
        }
        self.metrics_writer.record(ev);
        let all_failed = !batch_out.results.is_empty()
            && batch_out.results.iter().zip(jobs.iter()).all(|(r, job)| match r {
                Ok(o) => metrics::is_command_failure(&job.cmd, o),
                Err(_) => true,
            });
        if all_failed || notice.is_some() {
            Ok(CallToolResult::error(vec![ContentBlock::text(measured.text)]))
        } else {
            Ok(CallToolResult::success(vec![ContentBlock::text(measured.text)]))
        }
    }

    #[tool(
        description = "Run servers, REPLs and jobs that may pass 2 minutes in the background (start, read, write, kill, list). `wait_for` takes a regex, `port:<N>`, or `@exit` for a finished job. Multi-line `wait_for` regexes (`\\r?\\n`, `(?s)`) must start within the last 16 KiB before new output."
    )]
    async fn session(
        &self,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let t0 = Instant::now();
        let client = self.client_for(&ctx);
        let budget_client = self.budget_client_for(&ctx);
        let session_cap = self.session_cap(&budget_client, args.max_output_bytes);
        let action_name = args.action.clone();
        let action_cwd = args.cwd.clone();
        if ctx.ct.is_cancelled() {
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            let msg = output::cap_strict_envelope(
                format!("session request cancelled\n[{elapsed_ms}ms · error]"),
                session_cap,
            );
            let mut ev = metrics::build_session_event(
                &client,
                &action_name,
                action_cwd.as_deref(),
                elapsed_ms,
                msg.len() as u64,
                true,
            );
            ev.mark_cancelled();
            self.metrics_writer.record(ev);
            return Ok(CallToolResult::error(vec![ContentBlock::text(msg)]));
        }
        let sessions = self.sessions.clone();
        let root = self.root.clone();
        let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_watcher = {
            let ct = ctx.ct.clone();
            let flag = cancel_flag.clone();
            tokio::spawn(async move {
                ct.cancelled().await;
                flag.store(true, std::sync::atomic::Ordering::Relaxed);
            })
        };
        let cancel_for_blocking = cancel_flag.clone();
        let res = tokio::task::spawn_blocking(move || {
            let cancel_ref = Some(cancel_for_blocking.as_ref());
            match args.action.as_str() {
                "start" => {
                    let cmd = args
                        .cmd
                        .as_deref()
                        .ok_or_else(|| "session start requires `cmd`".to_string())?;
                    sessions.start_with_root_opts_cancel_cap(
                        cmd,
                        args.cwd.as_deref(),
                        root.as_deref(),
                        args.wait_for.as_deref(),
                        args.timeout_ms.or(args.wait_ms),
                        cancel_ref,
                        Some(session_cap),
                    )
                }
                "read" => {
                    let id = args
                        .id
                        .as_deref()
                        .ok_or_else(|| "session read requires `id`".to_string())?;
                    sessions.read_opts_cancel_cap(
                        id,
                        args.wait_ms,
                        args.wait_for.as_deref(),
                        args.timeout_ms,
                        cancel_ref,
                        Some(session_cap),
                    )
                }
                "write" => {
                    let id = args
                        .id
                        .as_deref()
                        .ok_or_else(|| "session write requires `id`".to_string())?;
                    let input = args
                        .input
                        .as_deref()
                        .ok_or_else(|| "session write requires `input`".to_string())?;
                    sessions.write_opts_cancel_cap(
                        id,
                        input,
                        args.wait_ms,
                        args.wait_for.as_deref(),
                        args.timeout_ms,
                        cancel_ref,
                        Some(session_cap),
                    )
                }
                "kill" => {
                    let id = args
                        .id
                        .as_deref()
                        .ok_or_else(|| "session kill requires `id`".to_string())?;
                    sessions.kill_cap(id, Some(session_cap))
                }
                "list" => sessions.list_cap(Some(session_cap)),
                other => Err(format!(
                    "unknown session action '{other}' (expected start, read, write, kill, or list)"
                )),
            }
        })
        .await;
        cancel_watcher.abort();

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        let was_cancelled = ctx.ct.is_cancelled()
            || cancel_flag.load(std::sync::atomic::Ordering::Relaxed);
        match res {
            Ok(Ok(text)) => {
                let text = output::cap_strict_envelope(text, session_cap);
                let mut ev = metrics::build_session_event(
                    &client,
                    &action_name,
                    action_cwd.as_deref(),
                    elapsed_ms,
                    text.len() as u64,
                    false,
                );
                if was_cancelled {
                    ev.mark_cancelled();
                }
                self.metrics_writer.record(ev);
                Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
            }
            Ok(Err(err)) => {
                let msg = output::cap_strict_envelope(
                    format!("{err}\n[{elapsed_ms}ms · error]"),
                    session_cap,
                );
                let mut ev = metrics::build_session_event(
                    &client,
                    &action_name,
                    action_cwd.as_deref(),
                    elapsed_ms,
                    msg.len() as u64,
                    true,
                );
                if was_cancelled {
                    ev.mark_cancelled();
                }
                self.metrics_writer.record(ev);
                Ok(CallToolResult::error(vec![ContentBlock::text(msg)]))
            }
            Err(e) => {
                let msg = output::cap_strict_envelope(
                    format!("session task error: {e}\n[{elapsed_ms}ms · error]"),
                    session_cap,
                );
                let mut ev = metrics::build_session_event(
                    &client,
                    &action_name,
                    action_cwd.as_deref(),
                    elapsed_ms,
                    msg.len() as u64,
                    true,
                );
                if was_cancelled {
                    ev.mark_cancelled();
                }
                self.metrics_writer.record(ev);
                Ok(CallToolResult::error(vec![ContentBlock::text(msg)]))
            }
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for FastshMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Fast cached Windows shell MCP with native POSIX/Bash scripting (`for`/`if`/`while`/`until`/`case`, functions, heredocs `<<`/`<<'`/`<<-`, `<<<`, arrays, `${X/a/b}`, `diff <(...)`, `set -o pipefail`; no PowerShell cmdlets; built-in `ls` omits `total`). Commands may be multi-line scripts. Start work that may pass 2 minutes with `session`, then `read` with `wait_for=\"@exit\"` and `timeout_ms` up to 170000. Use `run_batch` (`cwd` + `cmds` or `jobs` DAG) for parallel multi-command checks. Built-ins: `rg --counts`, `fd --max-results N`, `awk`, `jq`, `cut`, `tr`, `outline`, `slice file:1-80` or `slice file#symbol`, `diff`, `fetch`, `@N` read-only spill handles, and `session(wait_for=...)`.",
        )
    }

    async fn initialize(
        &self,
        request: rmcp::model::InitializeRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::InitializeResult, McpError> {
        let _ = self
            .client_name
            .set(resolve_client_info(&request.client_info));
        let _ = self
            .budget_client_name
            .set(resolve_budget_client_info(&request.client_info));
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
    }

    async fn discover(
        &self,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::DiscoverResult, McpError> {
        self.record_client_from_ctx(&context);
        Ok(rmcp::model::DiscoverResult::from_server_info(
            self.supported_protocol_versions().into_owned(),
            self.get_info(),
        ))
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, McpError> {
        self.record_client_from_ctx(&context);
        let supports_cache_hints = context
            .protocol_version()
            .is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28);
        Ok(rmcp::model::ListToolsResult {
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            tools: self.tool_router.list_all(),
            meta: None,
            next_cursor: None,
            ttl_ms: supports_cache_hints.then_some(0),
            cache_scope: supports_cache_hints.then_some(rmcp::model::CacheScope::Public),
        })
    }
}

fn resolve_cli_root_from_env(
    root_flag: Option<String>,
    env_res: Result<String, std::env::VarError>,
) -> anyhow::Result<Option<PathBuf>> {
    if let Some(r) = root_flag {
        return Ok(Some(shell::resolve_root_dir(&r)?));
    }
    match env_res {
        Ok(val) => Ok(Some(shell::resolve_root_dir(&val)?)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("FASTSH_ROOT is not valid Unicode/UTF-8")
        }
    }
}

fn resolve_cli_root(root_flag: Option<String>) -> anyhow::Result<Option<PathBuf>> {
    resolve_cli_root_from_env(root_flag, std::env::var("FASTSH_ROOT"))
}

/// Resolves the CLI working directory under `FASTSH_ROOT` against the caller's actual
/// process working directory instead of silently rebasing into `FASTSH_ROOT`.
/// Keeps in-root subdirectories intact and lets out-of-root working directories fail closed
/// with `[blocked by --root: ...]` and exit 1.
fn resolve_cli_effective_cwd_from(
    explicit_cwd: Option<&str>,
    resolved_root: Option<&Path>,
    process_cwd: &Path,
) -> Option<String> {
    if resolved_root.is_none() {
        return explicit_cwd.map(str::to_string);
    }
    let target = match explicit_cwd {
        Some(raw) if !raw.trim().is_empty() => {
            let p = shell::normalize_windows_path(raw.trim());
            if p.is_absolute()
                || matches!(p.components().next(), Some(std::path::Component::Prefix(_)))
            {
                p
            } else {
                process_cwd.join(p)
            }
        }
        _ => process_cwd.to_path_buf(),
    };
    let abs = std::path::absolute(&target).unwrap_or(target);
    let clean = shell::canonicalize_clean(&abs).unwrap_or(abs);
    Some(clean.to_string_lossy().into_owned())
}

fn main() -> anyhow::Result<()> {
    if std::env::args_os().len() == 1 && ui::launched_by_explorer_double_click() {
        if ui::spawn_detached_ui().is_ok() {
            return Ok(());
        }
        ui::hide_console_window();
        ui::run_ui_server(0, false, false, None)?;
        return Ok(());
    }

    let cli = Cli::parse();
    if let Some(Commands::Hook { host }) = cli.command {
        let out = install::run_hook_infallible(&host);
        let mut stdout = std::io::stdout().lock();
        let _ = std::io::Write::write_all(&mut stdout, out.as_bytes());
        let _ = std::io::Write::write_all(&mut stdout, b"\n");
        let _ = std::io::Write::flush(&mut stdout);
        return Ok(());
    }

    const WORKER_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(WORKER_THREAD_STACK_BYTES)
        .build()?;
    let res = rt.block_on(async_main(cli));
    rt.shutdown_timeout(std::time::Duration::from_millis(500));
    res
}

fn env_flag_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Applies `smart_digest` structural mapping to unpiped, unfiltered CLI `fetch` responses
/// above the default single-run output cap so CLI `fastsh run "fetch <url>"` matches MCP `run`.
/// Pass `--raw` or `--max-chars 0` (or pipe/redirect `fetch`) for the full body.
fn apply_cli_fetch_digest(out: &mut shell::RunOutput) -> usize {
    let raw_bytes = out.stdout.len() + out.stderr.len();
    if out.exit_code == 0 {
        if let Some(ref src) = out.source_ref {
            let cap = output::configured_max_output_bytes(output::DEFAULT_RUN_MAX_OUTPUT_BYTES);
            if cap > 0
                && src.kind != "raw"
                && !src.filtered
                && src.query.is_none()
                && out.stdout.len() > cap
            {
                let mut digested = output::render_source_ref(src, &out.stdout, cap);
                if !digested.is_empty() && !digested.ends_with('\n') {
                    digested.push('\n');
                }
                out.stdout = digested;
            }
        }
    }
    raw_bytes
}

fn write_cli_run_output(
    out: &shell::RunOutput,
    suppress_footer: bool,
    stdout_is_tty: bool,
    stderr_is_tty: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> std::io::Result<()> {
    if !stdout_is_tty {
        if let Some(ref raw) = out.raw_stdout_bytes {
            stdout.write_all(raw)?;
        } else if !out.stdout.is_empty() {
            stdout.write_all(out.stdout.as_bytes())?;
        }
    } else if !out.stdout.is_empty() {
        stdout.write_all(out.stdout.as_bytes())?;
    }
    stdout.flush()?;

    if !out.stderr.is_empty() {
        stderr.write_all(out.stderr.as_bytes())?;
    }
    if !suppress_footer && stdout_is_tty && stderr_is_tty {
        if !out.stderr.is_empty() && !out.stderr.ends_with('\n') {
            stderr.write_all(b"\n")?;
        }
        writeln!(stderr, "{}", out.timing_footer())?;
    }
    stderr.flush()?;
    Ok(())
}

async fn async_main(cli: Cli) -> anyhow::Result<()> {
    let Some(cmd) = cli.command else {
        use clap::CommandFactory;
        Cli::command().print_help()?;
        println!();
        return Ok(());
    };

    match cmd {
        Commands::Run {
            cmd,
            cwd,
            timeout_ms,
            quiet,
            json,
            stdin,
            no_stdin,
        } => {
            let stdin_mode = if stdin {
                shell::CliStdinMode::Force
            } else if no_stdin {
                shell::CliStdinMode::Disabled
            } else {
                shell::CliStdinMode::Auto
            };
            let resolved_root = resolve_cli_root(None)?;
            let effective_cwd = if resolved_root.is_some() {
                let proc_cwd = std::env::current_dir()?;
                resolve_cli_effective_cwd_from(cwd.as_deref(), resolved_root.as_deref(), &proc_cwd)
            } else {
                cwd.clone()
            };
            let mut out = shell::run_cli_command_with_root_and_stdin(
                &cmd,
                effective_cwd.as_deref().map(Path::new),
                resolved_root.as_deref(),
                timeout_ms,
                stdin_mode,
            )
            .await?;
            let raw_bytes = apply_cli_fetch_digest(&mut out);
            metrics::attach_replaceable_hint(&mut out, &cmd);
            let mut stdout = std::io::stdout();
            let mut stderr = std::io::stderr();
            let suppress_footer = quiet || env_flag_truthy("FASTSH_QUIET");
            let stdout_is_tty = stdout.is_terminal();
            let sent_bytes = if json {
                let text = format!("{}\n", out.to_json());
                stdout.write_all(text.as_bytes())?;
                stdout.flush()?;
                text.len()
            } else {
                write_cli_run_output(
                    &out,
                    suppress_footer,
                    stdout_is_tty,
                    stderr.is_terminal(),
                    &mut stdout,
                    &mut stderr,
                )?;
                let raw = out.raw_stdout_bytes.as_ref().filter(|_| !stdout_is_tty);
                raw.map_or(out.stdout.len(), Vec::len) + out.stderr.len()
            };
            let measured = output::FormattedOutput {
                text: String::new(),
                raw_bytes,
                sent_bytes,
                spilled: false,
            };
            metrics::record_event(&metrics::build_run_event(
                "cli",
                "cli",
                &cmd,
                cwd.as_deref(),
                &out,
                &measured,
            ));
            if out.exit_code != 0 {
                std::process::exit(out.exit_code);
            }
        }
        Commands::Batch {
            cmds,
            cwd,
            max_concurrency,
            timeout_ms,
            stdin,
            json,
        } => {
            let resolved_root = resolve_cli_root(None)?;
            let mut jobs = Vec::new();
            if stdin {
                let mut raw = String::new();
                std::io::stdin().read_to_string(&mut raw)?;
                let items: Vec<StdinBatchItem> = serde_json::from_str(&raw)?;
                for item in items {
                    match item {
                        StdinBatchItem::Cmd(c) => jobs.push(BatchJob {
                            id: None,
                            cmd: c,
                            cwd: cwd.clone(),
                            timeout_ms,
                            after: Vec::new(),
                            after_any: Vec::new(),
                            reserve_output_bytes: None,
                        }),
                        StdinBatchItem::Obj {
                            cmd,
                            cwd: item_cwd,
                            timeout_ms: item_timeout,
                        } => jobs.push(BatchJob {
                            id: None,
                            cmd,
                            cwd: item_cwd.or_else(|| cwd.clone()),
                            timeout_ms: item_timeout.or(timeout_ms),
                            after: Vec::new(),
                            after_any: Vec::new(),
                            reserve_output_bytes: None,
                        }),
                    }
                }
            }
            for c in cmds {
                jobs.push(BatchJob {
                    id: None,
                    cmd: c,
                    cwd: cwd.clone(),
                    timeout_ms,
                    after: Vec::new(),
                    after_any: Vec::new(),
                    reserve_output_bytes: None,
                });
            }
            if jobs.is_empty() {
                anyhow::bail!("no batch jobs provided");
            }
            if resolved_root.is_some() {
                let proc_cwd = std::env::current_dir()?;
                for job in &mut jobs {
                    job.cwd = resolve_cli_effective_cwd_from(
                        job.cwd.as_deref(),
                        resolved_root.as_deref(),
                        &proc_cwd,
                    );
                }
            }
            let batch_out = shell::run_batch_with_root(jobs.clone(), max_concurrency, resolved_root.as_deref()).await;
            let formatted_text = if json {
                batch_out.to_json(&jobs).to_string()
            } else {
                batch_out.format_output(&jobs)
            };
            let measured = output::FormattedOutput {
                text: formatted_text.clone(),
                raw_bytes: formatted_text.len(),
                sent_bytes: formatted_text.len(),
                spilled: false,
            };
            metrics::record_event(&metrics::build_batch_event(
                "cli",
                "batch",
                &jobs,
                &batch_out,
                &measured,
            ));
            println!("{formatted_text}");
            workspace_cache::global().flush_pending_index_writes();
            let mut exit_code = 0i32;
            for r in &batch_out.results {
                match r {
                    Ok(run) if run.timed_out => {
                        exit_code = 124;
                        break;
                    }
                    Ok(run) if run.exit_code != 0 && exit_code == 0 => {
                        exit_code = run.exit_code;
                    }
                    Err(_) if exit_code == 0 => {
                        exit_code = 1;
                    }
                    _ => {}
                }
            }
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }
        Commands::Doctor { json } => {
            println!("{}", session::run_doctor(json).await);
        }
        Commands::Install {
            dry_run,
            root,
            with_rules,
            no_hooks,
            only,
            profile,
            no_copy,
            binary,
            no_mcp,
        } => match install::run_install_opts_no_mcp(
            dry_run,
            root.as_deref(),
            with_rules,
            no_hooks,
            only.as_deref(),
            profile.as_deref(),
            no_copy,
            binary.as_deref(),
            no_mcp,
        ) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("install error: {e}");
                std::process::exit(1);
            }
        },
        Commands::Uninstall { dry_run } => match install::run_uninstall(dry_run) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("uninstall error: {e}");
                std::process::exit(1);
            }
        },
        Commands::Hook { .. } => unreachable!("handled cleanly before runtime startup"),
        Commands::Mcp { root } => {
            let resolved_root = resolve_cli_root(root)?;
            let mcp = FastshMcp::new(resolved_root);
            let metrics_writer = mcp.metrics_writer();
            let service = mcp.serve(rmcp::transport::stdio()).await?;
            let wait_res = service.waiting().await;
            let _ = tokio::task::spawn_blocking(move || {
                metrics_writer.shutdown();
                workspace_cache::global().flush_pending_index_writes();
            })
            .await;
            wait_res?;
        }
        Commands::Stats {
            window,
            from,
            to,
            json,
        } => {
            let date_range = metrics::DateRange::parse(from.as_deref(), to.as_deref())
                .map_err(anyhow::Error::msg)?;
            let path = metrics::metrics_path();
            let alerts_since_ms = metrics::read_alerts_cleared_ms(&path);
            let agents = install::inspect_agent_status();
            let snap = metrics::aggregate_ledger_windowed(
                &path,
                metrics::TimeWindow::parse(&window),
                date_range,
                None,
                None,
                agents,
                metrics::now_unix_ms(),
                alerts_since_ms,
            );
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                print!("{}", metrics::format_stats_cli(&snap));
            }
        }
        Commands::Ui {
            port,
            no_open,
            browser,
            from,
            to,
        } => {
            let date_range = metrics::DateRange::parse(from.as_deref(), to.as_deref())
                .map_err(anyhow::Error::msg)?;
            ui::run_ui_server_with_range(port, no_open, browser, None, date_range)?;
        }
        Commands::Update { check } => match update::run_update(check).await {
            Ok(msg) => print!("{msg}"),
            Err(e) => {
                eprintln!("update error: {e}");
                std::process::exit(1);
            }
        },
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_output_cap_passes_small_and_saves_large() {
        let small = "hello\nworld\n".to_string();
        assert_eq!(output::cap_mcp_output(small.clone(), 32_768), small);
        assert_eq!(output::cap_mcp_output("x".repeat(50_000), 0).len(), 50_000);

        let large: String = (0..1000).map(|i| format!("LINE_{i:04}_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n")).collect();
        let total = large.len();
        assert!(total > 32_768);
        let capped = output::cap_mcp_output(large.clone(), 32_768);
        assert!(capped.len() <= 32_768 && capped.len() < total);
        assert!(capped.contains("LINE_0000_"));
        assert!(capped.contains("LINE_0999_"));
        assert!(capped.contains("output capped:"));

        let marker = "file: ";
        let start = capped.rfind(marker).unwrap() + marker.len();
        let end = capped[start..].find([']', '\n']).unwrap_or(capped.len() - start) + start;
        let saved_path = PathBuf::from(capped[start..end].trim());
        assert_eq!(std::fs::read_to_string(&saved_path).unwrap(), large);
        let _ = std::fs::remove_file(&saved_path);
    }

    #[test]
    fn mcp_schema_has_zero_anyof_and_keeps_three_tools() {
        let srv = FastshMcp::new(None);
        let tools = srv.tool_router.list_all();
        assert_eq!(tools.len(), 3);
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(names, vec!["run", "run_batch", "session"]);
        let raw = serde_json::to_string(&tools).unwrap();
        assert!(!raw.contains("\"anyOf\""), "schema must not use anyOf for Gemini/Antigravity compatibility");
        assert!(!raw.contains("\"oneOf\""), "schema must not use oneOf for Gemini/Antigravity compatibility");
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed[1]["inputSchema"]["properties"]["cmds"]["items"]["type"], "string");
        for tool in &parsed {
            let props = tool["inputSchema"]["properties"].as_object().unwrap();
            for alias in ["command", "CommandLine", "commands", "items", "session_id"] {
                assert!(!props.contains_key(alias), "unexpected schema property {alias}");
            }
            assert_eq!(
                tool["_meta"]["anthropic/alwaysLoad"],
                serde_json::Value::Bool(true),
                "expected _meta.anthropic/alwaysLoad=true on tool {}",
                tool["name"]
            );
        }
    }

    #[test]
    fn empty_root_is_rejected() {
        assert!(resolve_cli_root(Some("".to_string())).is_err());
        assert!(resolve_cli_root(Some("   ".to_string())).is_err());
    }

    #[test]
    fn resolve_cli_root_fails_closed_on_not_unicode() {
        let res = resolve_cli_root_from_env(
            None,
            Err(std::env::VarError::NotUnicode(std::ffi::OsString::from("bad_root"))),
        );
        assert!(res.is_err());
        assert!(resolve_cli_root_from_env(None, Err(std::env::VarError::NotPresent))
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn mcp_run_error_records_metrics_and_session_error_reports_real_elapsed_ms() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "fastsh_mcp_err_metrics_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&metrics_file);
        let mcp = FastshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer();

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });

        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo 'unterminated"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"session","arguments":{"action":"bogus"}}}"#,
        ];
        for m in msgs {
            w.write_all(m.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        w.flush().await.unwrap();

        let mut resps = Vec::new();
        for _ in 0..4 {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            resps.push(v);
        }

        let tools_resp = resps.iter().find(|v| v["id"] == 2).unwrap();
        let tools = tools_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        let raw_tools = serde_json::to_string(tools).unwrap();
        assert!(!raw_tools.contains("\"anyOf\""));
        assert!(!raw_tools.contains("\"oneOf\""));
        for tool in tools {
            assert_eq!(tool["_meta"]["anthropic/alwaysLoad"], true);
        }

        let run_resp = resps.iter().find(|v| v["id"] == 3).unwrap();
        assert_eq!(run_resp["result"]["isError"], true);

        let sess_resp = resps.iter().find(|v| v["id"] == 4).unwrap();
        assert_eq!(sess_resp["result"]["isError"], true);
        let sess_text = sess_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(sess_text.contains("ms · error]"), "unexpected footer: {sess_text}");

        drop(w);
        drop(reader);
        server_task.await.unwrap();
        writer.shutdown();

        let recorded = metrics::read_events_from_path(&metrics_file);
        assert_eq!(recorded.len(), 2, "expected run + session error events in isolated temp ledger");
        assert!(recorded.iter().all(|e| e.failed == 1));
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
    }

    #[test]
    fn cli_run_output_never_writes_footnote_to_stdout_and_gates_stderr_on_tty_and_quiet() {
        let out = shell::RunOutput {
            stdout: "hello\n".to_string(),
            raw_stdout_bytes: None,
            stderr: "warn".to_string(),
            exit_code: 0,
            elapsed_ms: 2,
            elapsed_us: 2000,
            used_builtin: true,
            used_external: false,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: None,
            hint: None,
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        };

        // 1. Redirected stdout (`stdout_is_tty = false`): clean stdout, no footnote on either stream
        let (mut so, mut se) = (Vec::new(), Vec::new());
        write_cli_run_output(&out, false, false, true, &mut so, &mut se).unwrap();
        assert_eq!(String::from_utf8(so).unwrap(), "hello\n");
        assert_eq!(String::from_utf8(se).unwrap(), "warn");

        // 2. Redirected stderr (`stderr_is_tty = false`): clean stdout & stderr
        let (mut so, mut se) = (Vec::new(), Vec::new());
        write_cli_run_output(&out, false, true, false, &mut so, &mut se).unwrap();
        assert_eq!(String::from_utf8(so).unwrap(), "hello\n");
        assert_eq!(String::from_utf8(se).unwrap(), "warn");

        // 3. Interactive TTY (`stdout_is_tty && stderr_is_tty && !quiet`): footnote goes ONLY to stderr
        let (mut so, mut se) = (Vec::new(), Vec::new());
        write_cli_run_output(&out, false, true, true, &mut so, &mut se).unwrap();
        assert_eq!(String::from_utf8(so).unwrap(), "hello\n");
        let se_str = String::from_utf8(se).unwrap();
        assert!(se_str.starts_with("warn\n[2ms · built-in]"), "{se_str}");

        // 4. Explicit `--quiet`: suppresses footnote even on interactive TTY
        let (mut so, mut se) = (Vec::new(), Vec::new());
        write_cli_run_output(&out, true, true, true, &mut so, &mut se).unwrap();
        assert_eq!(String::from_utf8(so).unwrap(), "hello\n");
        assert_eq!(String::from_utf8(se).unwrap(), "warn");
    }

    #[test]
    fn cli_fetch_applies_smart_digest_only_to_unfiltered_non_raw_large_docs() {
        let mut big_md = String::from("# Struct String\n\nOverview paragraph.\n\n");
        for i in 1..=220 {
            big_md.push_str(&format!(
                "## Method {i}\n\nDetailed documentation paragraph for method {i} with concrete examples and invariants.\n\n"
            ));
        }
        assert!(big_md.len() > output::DEFAULT_RUN_MAX_OUTPUT_BYTES);

        let mk_out = |kind: &str, filtered: bool, has_ref: bool| shell::RunOutput {
            stdout: big_md.clone(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code: 0,
            elapsed_ms: 10,
            elapsed_us: 10_000,
            used_builtin: true,
            used_external: false,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: Some("web · cached".into()),
            hint: None,
            source_ref: has_ref.then(|| shell::SourceRef {
                url: "https://doc.rust-lang.org/std/string/struct.String.html".into(),
                cache_path: None,
                kind: kind.into(),
                query: None,
                keep_links: false,
                filtered,
            }),
            web_raw_bytes: big_md.len(),
            web_hits: 1,
            web_cached_hits: 1,
        };

        // 1. Default CLI `fetch <url>` produces the compact structural map (matching MCP `run`).
        let mut default_out = mk_out("md", false, true);
        let raw_b = apply_cli_fetch_digest(&mut default_out);
        assert_eq!(raw_b, big_md.len());
        assert!(default_out.stdout.len() <= output::DEFAULT_RUN_MAX_OUTPUT_BYTES);
        assert!(
            default_out.stdout.contains("--- map (") && default_out.stdout.contains("[jump:"),
            "expected structural map, got:\n{}",
            &default_out.stdout[..default_out.stdout.len().min(600)]
        );

        // 2. `--raw` (`kind == "raw"`) prints raw body without smart digest.
        let mut raw_out = mk_out("raw", false, true);
        apply_cli_fetch_digest(&mut raw_out);
        assert_eq!(raw_out.stdout, big_md);

        // 3. Explicit `--max-chars 0` / `--lines` / `--section` (`filtered == true`) stays verbatim.
        let mut filtered_out = mk_out("md", true, true);
        apply_cli_fetch_digest(&mut filtered_out);
        assert_eq!(filtered_out.stdout, big_md);

        // 4. Piped/redirected fetch (`source_ref == None`) stays verbatim.
        let mut piped_out = mk_out("md", false, false);
        apply_cli_fetch_digest(&mut piped_out);
        assert_eq!(piped_out.stdout, big_md);
    }

    #[tokio::test]
    async fn cli_fastsh_root_does_not_silently_rebase_out_of_root_or_subdir_cwd() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_issue47_cli_cwd_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("root");
        let sub = root.join("sub");
        let deep = sub.join("deep");
        let outside = base.join("outside");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("rootfile.txt"), "r").unwrap();
        std::fs::write(sub.join("subfile.txt"), "s").unwrap();
        std::fs::write(outside.join("out.txt"), "o").unwrap();

        let canon_root = shell::canonicalize_clean(&root).unwrap();
        let canon_sub = shell::canonicalize_clean(&sub).unwrap();

        // 1. Issue #47: caller's process cwd is `base` (outside FASTSH_ROOT) and `--cwd` is omitted.
        // Effective CLI cwd stays `base`, so `rm -rf root` / `rm -rf outside` fail closed with exit 1
        // instead of silently rebasing into `root` and returning exit 0 on ENOENT.
        let cwd_outside = resolve_cli_effective_cwd_from(None, Some(&canon_root), &base);
        for cmd in ["rm -rf root", "rm -rf outside"] {
            let out = shell::run_cli_command_with_root(
                cmd,
                cwd_outside.as_deref(),
                None,
                Some(&canon_root),
            )
            .await
            .unwrap();
            assert_eq!(out.exit_code, 1, "{cmd}: stdout={} stderr={}", out.stdout, out.stderr);
            assert!(
                out.stderr.contains("[blocked by --root:") && out.stderr.contains("escapes allowed root"),
                "{cmd}: stderr={}",
                out.stderr
            );
        }
        assert!(root.join("rootfile.txt").is_file());
        assert!(outside.join("out.txt").is_file());

        // 2. Caller's process cwd is `root/sub` (inside FASTSH_ROOT): stays in `root/sub`, does not jump up to `root`.
        let cwd_sub = resolve_cli_effective_cwd_from(None, Some(&canon_root), &sub);
        let out_pwd = shell::run_cli_command_with_root(
            "pwd",
            cwd_sub.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(out_pwd.exit_code, 0, "stderr={}", out_pwd.stderr);
        assert!(
            out_pwd
                .stdout
                .trim()
                .eq_ignore_ascii_case(&canon_sub.to_string_lossy()),
            "expected {}, got {}",
            canon_sub.display(),
            out_pwd.stdout
        );

        // 3. Explicit `--cwd` inside root (real OS process cwd stays outside victim tree):
        //    all four matrix cases from Issue #47 return exit 1 and name operand + root.
        let cwd_root = resolve_cli_effective_cwd_from(Some("root"), Some(&canon_root), &base);
        let r1 = shell::run_cli_command_with_root(
            "cd sub && rm -rf ..",
            cwd_root.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(r1.exit_code, 1);
        assert!(root.join("rootfile.txt").is_file());

        let r2 = shell::run_cli_command_with_root(
            "cd sub/deep && rm -rf ..",
            cwd_root.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(r2.exit_code, 1);
        assert!(sub.join("subfile.txt").is_file());

        let r3 = shell::run_cli_command_with_root(
            &format!("rm -rf '{}'", canon_root.display()),
            cwd_root.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(r3.exit_code, 1);
        assert!(
            r3.stderr.contains("[blocked by --root: cannot delete root directory")
                && r3.stderr.contains(&canon_root.to_string_lossy().to_string()),
            "stderr={}",
            r3.stderr
        );
        assert!(root.join("rootfile.txt").is_file());

        let r4 = shell::run_cli_command_with_root(
            "rm -rf ../outside",
            cwd_root.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(r4.exit_code, 1);
        assert!(
            r4.stderr.contains("[blocked by --root: '../outside' escapes allowed root")
                && r4.stderr.contains(&canon_root.to_string_lossy().to_string()),
            "stderr={}",
            r4.stderr
        );
        assert!(outside.join("out.txt").is_file());

        // 4. `mv` also refuses moving the root directory itself
        let r_mv_root = shell::run_cli_command_with_root(
            &format!("mv '{}' sub/moved", canon_root.display()),
            cwd_root.as_deref(),
            None,
            Some(&canon_root),
        )
        .await
        .unwrap();
        assert_eq!(r_mv_root.exit_code, 1);
        assert!(
            r_mv_root.stderr.contains("[blocked by --root: cannot move root directory"),
            "stderr={}",
            r_mv_root.stderr
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn cli_run_preserves_raw_binary_stdout_when_redirected_and_keeps_utf16_and_gbk_text() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_issue48_bin_cli_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // 256-byte binary fixture (0x00..=0xFF)
        let bin: Vec<u8> = (0u8..=255u8).collect();
        std::fs::write(base.join("bin.dat"), &bin).unwrap();

        // UTF-16LE BOM text fixture ("Hi\n") — must still decode as text, NOT pass raw UTF-16
        let utf16 = vec![0xFF, 0xFE, b'H', 0x00, b'i', 0x00, b'\n', 0x00];
        std::fs::write(base.join("utf16.txt"), &utf16).unwrap();

        // 1. Direct built-in fast path (`cat bin.dat`)
        let out_direct = shell::run_cli_command_with_root("cat bin.dat", Some(&cwd), None, None)
            .await
            .unwrap();
        assert_eq!(out_direct.exit_code, 0);
        assert_eq!(out_direct.raw_stdout_bytes.as_deref(), Some(bin.as_slice()));
        let (mut so_redir, mut se_redir) = (Vec::new(), Vec::new());
        write_cli_run_output(&out_direct, false, false, false, &mut so_redir, &mut se_redir)
            .unwrap();
        assert_eq!(so_redir, bin);
        // Interactive TTY still writes UTF-8 text (lossy) rather than raw NUL/control bytes
        let (mut so_tty, mut se_tty) = (Vec::new(), Vec::new());
        write_cli_run_output(&out_direct, true, true, true, &mut so_tty, &mut se_tty).unwrap();
        assert_eq!(so_tty, out_direct.stdout.as_bytes());

        // 2. Deno shell path (`cat bin.dat; true`)
        let out_deno =
            shell::run_cli_command_with_root("cat bin.dat; true", Some(&cwd), None, None)
                .await
                .unwrap();
        assert_eq!(out_deno.exit_code, 0);
        assert_eq!(out_deno.raw_stdout_bytes.as_deref(), Some(bin.as_slice()));

        // 3. Inside-fastsh redirect (`cat bin.dat > copy.dat`) stays byte-identical
        let out_in =
            shell::run_cli_command_with_root("cat bin.dat > copy.dat", Some(&cwd), None, None)
                .await
                .unwrap();
        assert_eq!(out_in.exit_code, 0);
        assert_eq!(std::fs::read(base.join("copy.dat")).unwrap(), bin);

        // 4. UTF-16LE BOM text still decodes to UTF-8 (not treated as binary)
        let out_u16 = shell::run_cli_command_with_root("cat utf16.txt", Some(&cwd), None, None)
            .await
            .unwrap();
        assert_eq!(out_u16.exit_code, 0);
        assert!(out_u16.raw_stdout_bytes.is_none());
        assert_eq!(out_u16.stdout, "Hi\n");

        // 5. MCP path (`run_command`, ephemeral=false) does NOT populate raw_stdout_bytes
        let out_mcp = shell::run_command("cat bin.dat", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(out_mcp.exit_code, 0);
        assert!(out_mcp.raw_stdout_bytes.is_none());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn mcp_server_survives_issue50_deep_shell_and_jq_inputs() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "fastsh_mcp_issue50_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&metrics_file);
        let mcp = FastshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer();

        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });

        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let and_300 = format!("{}true", "true && ".repeat(300));
        let sub_150 = format!("{}echo x{}", "(".repeat(150), ")".repeat(150));
        let jq_13k = format!("jq -n '{}'", vec!["1"; 13_001].join("+"));

        let msgs = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo alive"}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":and_300}}}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"cmd":sub_150}}}),
            serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run","arguments":{"cmd":jq_13k}}}),
            serde_json::json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo alive"}}}),
        ];
        for m in msgs {
            let line = serde_json::to_string(&m).unwrap();
            w.write_all(line.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        w.flush().await.unwrap();

        let mut resps = Vec::new();
        for _ in 0..6 {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "MCP server exited prematurely");
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            resps.push(v);
        }

        let r2 = resps.iter().find(|v| v["id"] == 2).unwrap();
        assert!(r2["result"]["content"][0]["text"].as_str().unwrap().contains("alive"));

        for id in [3, 4] {
            let r_bad = resps.iter().find(|v| v["id"] == id).unwrap();
            assert_eq!(r_bad["result"]["isError"], true, "id={id}: {r_bad}");
            let text = r_bad["result"]["content"][0]["text"].as_str().unwrap();
            assert!(text.contains("shell parse error"), "id={id}: {text}");
        }

        let r5 = resps.iter().find(|v| v["id"] == 5).unwrap();
        let text5 = r5["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text5.contains("maximum depth"), "id=5: {text5}");

        let r6 = resps.iter().find(|v| v["id"] == 6).unwrap();
        assert_ne!(r6["result"]["isError"], true, "id=6: {r6}");
        assert!(r6["result"]["content"][0]["text"].as_str().unwrap().contains("alive"));

        drop(w);
        drop(reader);
        server_task.await.unwrap();
        writer.shutdown();
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
    }

    async fn run_mcp_client_attribution_test(
        tag: &str,
        msgs: &[&str],
    ) -> (Vec<serde_json::Value>, Vec<metrics::MetricEvent>) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "fastsh_mcp_client_attr_{tag}_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&metrics_file);
        let mcp = FastshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer();

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });

        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let mut resps = Vec::new();
        for m in msgs {
            let req: serde_json::Value = serde_json::from_str(m).unwrap();
            w.write_all(m.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
            w.flush().await.unwrap();
            if !req["id"].is_null() {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap();
                assert!(n > 0, "MCP server exited before sending response for {m}");
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                resps.push(v);
            }
        }

        drop(w);
        drop(reader);
        server_task.await.unwrap();
        writer.shutdown();

        let recorded = metrics::read_events_from_path(&metrics_file);
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
        (resps, recorded)
    }

    #[tokio::test]
    async fn mcp_2026_07_28_inline_client_info_attributes_all_tools_without_initialize() {
        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo hi"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"codex-mcp-client","title":"Codex","version":"0.174.0"}}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["echo batch"]},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"desktop-app","title":"Codex Desktop","version":"0.174.0"}}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"session","arguments":{"action":"list"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo switched"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"cursor-vscode","version":"1.0"}}}}"#,
        ];

        let (resps, recorded) =
            run_mcp_client_attribution_test("inline_2026_07_28", &msgs).await;
        for r in &resps {
            assert!(r["error"].is_null(), "unexpected JSON-RPC error: {r}");
            assert_ne!(r["result"]["isError"], true, "unexpected tool error: {r}");
        }

        let clients: Vec<&str> = recorded.iter().map(|e| e.client.as_str()).collect();
        assert_eq!(clients, vec!["codex", "codex", "codex", "cursor"]);
    }

    #[tokio::test]
    async fn mcp_2026_07_28_discover_and_list_tools_cache_client_info_for_later_calls() {
        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"claude-code","version":"2.0"}}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo cached"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
        ];

        let (resps, recorded) =
            run_mcp_client_attribution_test("discover_cache_2026_07_28", &msgs).await;
        for r in &resps {
            assert!(r["error"].is_null(), "unexpected JSON-RPC error: {r}");
        }
        let tools = resps[1]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        for tool in tools {
            assert_eq!(tool["_meta"]["anthropic/alwaysLoad"], true);
        }
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].client, "claude-code");

        // Also verify `tools/list` alone caches `clientInfo` for later calls that omit it.
        let list_msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"desktop-app","title":"Codex Desktop","version":"1.0"}}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo list-cached"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
        ];
        let (list_resps, list_recorded) =
            run_mcp_client_attribution_test("list_cache_2026_07_28", &list_msgs).await;
        for r in &list_resps {
            assert!(r["error"].is_null(), "unexpected JSON-RPC error: {r}");
        }
        assert_eq!(list_recorded.len(), 1);
        assert_eq!(list_recorded[0].client, "codex");
    }

    #[tokio::test]
    async fn mcp_legacy_initialize_uses_client_info_title_fallback() {
        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"desktop-app","title":"Codex Desktop","version":"1.0"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo legacy"}}}"#,
        ];

        let (resps, recorded) = run_mcp_client_attribution_test("legacy_title", &msgs).await;
        for r in &resps {
            assert!(r["error"].is_null(), "unexpected JSON-RPC error: {r}");
        }
        let run_resp = resps.iter().find(|r| r["id"] == 2).unwrap();
        assert_ne!(run_resp["result"]["isError"], true, "unexpected tool error: {run_resp}");

        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].client, "codex");
    }

    #[test]
    fn explicit_client_from_info_prefers_name_then_title() {
        let info = |v: serde_json::Value| -> rmcp::model::Implementation {
            serde_json::from_value(v).unwrap()
        };
        let name_and_title =
            info(serde_json::json!({"name":"cursor-vscode","title":"Codex","version":"1"}));
        assert_eq!(explicit_client_from_info(&name_and_title).as_deref(), Some("cursor"));
        let title_only =
            info(serde_json::json!({"name":"desktop-app","title":"Codex Desktop","version":"1"}));
        assert_eq!(explicit_client_from_info(&title_only).as_deref(), Some("codex"));
        let unknown = info(serde_json::json!({"name":"desktop-app","title":"App","version":"1"}));
        assert_eq!(explicit_client_from_info(&unknown), None);
        let no_title = info(serde_json::json!({"name":"mcp-client","version":"1"}));
        assert_eq!(explicit_client_from_info(&no_title), None);
    }

    #[tokio::test]
    async fn mcp_host_negotiated_mtu_caps_antigravity_and_unknown_at_8800_and_large_hosts_at_16384() {
        let dir = std::env::temp_dir().join(format!(
            "fastsh_mcp_mtu_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file_a = dir.join("big.rs");
        let file_b = dir.join("tail.rs");
        let mut content_a = String::new();
        for i in 1..=350 {
            content_a.push_str(&format!(
                "pub fn func_{i:03}() -> &'static str {{ \"warning: error: sample_line_payload_{i:03}\" }}\n"
            ));
        }
        assert!(content_a.len() > 20_000);
        let content_b: String = (1..=40)
            .map(|i| format!("pub const B_{i:02}: usize = {i};\n"))
            .collect();
        std::fs::write(&file_a, &content_a).unwrap();
        std::fs::write(&file_b, &content_b).unwrap();

        let cwd_str = dir.to_string_lossy().replace('\\', "/");
        let call_arg = |cmd: &str, max_b: Option<usize>| -> serde_json::Value {
            let mut obj = serde_json::json!({
                "cmd": cmd,
                "cwd": cwd_str,
                "compact": false,
            });
            if let Some(m) = max_b {
                obj["max_output_bytes"] = serde_json::json!(m);
            }
            obj
        };

        let cleanup_spill = |text: &str| {
            for marker in ["file: ", "full output saved to: "] {
                if let Some(pos) = text.rfind(marker) {
                    let rest = &text[pos + marker.len()..];
                    let end = rest.find([']', '\n']).unwrap_or(rest.len());
                    let raw = rest[..end].trim();
                    let path = raw.split(" — ").next().unwrap_or(raw).trim();
                    let _ = std::fs::remove_file(path);
                }
            }
        };

        // 1. Antigravity: `run` defaults to <= 8,800 B with lossless slice + multi-target cursor;
        //    explicit `max_output_bytes: 0` is honored; `session` inherits <= 8,800 B MTU.
        let agy_msgs = [
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "antigravity", "version": "2.0"}}
            }).to_string(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "run", "arguments": call_arg("slice big.rs:1-350 tail.rs:1-40", None)}
            }).to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "run", "arguments": call_arg("slice big.rs:1-350", Some(0))}
            }).to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "session", "arguments": {
                    "action": "start",
                    "cmd": "cmd /c type big.rs",
                    "cwd": cwd_str,
                    "wait_for": "func_350",
                    "timeout_ms": 5000
                }}
            }).to_string(),
        ];
        let agy_refs: Vec<&str> = agy_msgs.iter().map(String::as_str).collect();
        let (agy_resps, _) = run_mcp_client_attribution_test("mtu_agy", &agy_refs).await;

        let r2_text = agy_resps.iter().find(|r| r["id"] == 2).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        cleanup_spill(r2_text);
        assert!(
            r2_text.len() <= output::DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            "antigravity run exceeded 8800B: {}",
            r2_text.len()
        );
        assert!(!r2_text.contains("middle anchors"), "{r2_text}");
        assert!(!r2_text.contains("[build/test log"), "{r2_text}");
        assert!(
            r2_text.contains("continue: slice big.rs:") && r2_text.contains("tail.rs:1-40"),
            "missing multi-target cursor:\n{r2_text}"
        );

        let r3_text = agy_resps.iter().find(|r| r["id"] == 3).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(
            r3_text.len() > 20_000,
            "explicit max_output_bytes=0 was not honored: {}",
            r3_text.len()
        );

        let r4_text = agy_resps.iter().find(|r| r["id"] == 4).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        cleanup_spill(r4_text);
        assert!(
            r4_text.len() <= output::DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            "antigravity session exceeded 8800B: {}",
            r4_text.len()
        );

        // 2. Unknown/unidentified client defaults conservatively to <= 8,800 B.
        let unk_msgs = [
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "mystery-ide", "version": "1.0"}}
            }).to_string(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "run", "arguments": call_arg("slice big.rs:1-350", None)}
            }).to_string(),
        ];
        let unk_refs: Vec<&str> = unk_msgs.iter().map(String::as_str).collect();
        let (unk_resps, _) = run_mcp_client_attribution_test("mtu_unknown", &unk_refs).await;
        let unk_text = unk_resps.iter().find(|r| r["id"] == 2).unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        cleanup_spill(unk_text);
        assert!(
            unk_text.len() <= output::DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            "unknown client exceeded conservative 8800B MTU: {}",
            unk_text.len()
        );

        // 3. Confirmed large-window hosts (Claude Code / Codex / Cursor) get 16,384 B MTU.
        //    A ~12 KB slice passes through intact without truncating at 8,800 B.
        for (tag, client_name) in [
            ("mtu_claude", "claude-code"),
            ("mtu_codex", "codex-mcp-client"),
            ("mtu_cursor", "cursor-vscode"),
        ] {
            let large_msgs = [
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": client_name, "version": "1.0"}}
                }).to_string(),
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "run", "arguments": call_arg("slice big.rs:1-140", None)}
                }).to_string(),
            ];
            let refs: Vec<&str> = large_msgs.iter().map(String::as_str).collect();
            let (resps, _) = run_mcp_client_attribution_test(tag, &refs).await;
            let text = resps.iter().find(|r| r["id"] == 2).unwrap()["result"]["content"][0]["text"]
                .as_str()
                .unwrap();
            assert!(
                text.len() > 10_000 && text.len() <= output::DEFAULT_RUN_MAX_OUTPUT_BYTES,
                "{client_name} expected 10..16KB intact slice, got {}B",
                text.len()
            );
            assert!(!text.contains("truncated at L"), "{client_name} unexpectedly truncated at 8.8KB");
            assert!(text.contains("140: pub fn func_140"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mcp_run_batch_reserve_output_bytes_issue109() {
        let dir = std::env::temp_dir().join(format!(
            "fastsh-issue109-mcp-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut sample = String::from("func(test)\n");
        for i in 1..=100 {
            sample.push_str(&format!(
                "line{i:03} example data 012345678901234567890123456789\n"
            ));
        }
        std::fs::write(dir.join("sample.txt"), &sample).unwrap();

        let cleanup_batch_spill = |text: &str| {
            if let Some(idx) = text.find("full batch saved to: ") {
                let rest = &text[idx + "full batch saved to: ".len()..];
                let end = rest.find(']').unwrap_or(rest.len());
                let _ = std::fs::remove_file(rest[..end].trim());
            }
        };

        let cwd_str = dir.to_string_lossy().to_string();
        let msgs = [
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "codex-mcp-client", "version": "1.0"}}
            })
            .to_string(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "run_batch",
                    "arguments": {
                        "cwd": cwd_str,
                        "compact": false,
                        "max_output_bytes": 1500,
                        "jobs": [
                            {"cmd": "slice sample.txt:1-12", "reserve_output_bytes": 900},
                            {"cmd": "slice sample.txt:13-75"}
                        ]
                    }
                }
            })
            .to_string(),
        ];
        let refs: Vec<&str> = msgs.iter().map(String::as_str).collect();
        let (resps, _) = run_mcp_client_attribution_test("issue109_batch_reserve", &refs).await;
        let text = resps
            .iter()
            .find(|r| r["id"] == 2)
            .unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        cleanup_batch_spill(text);

        assert!(
            text.len() <= 1500,
            "run_batch response exceeded 1500B ({}B):\n{text}",
            text.len()
        );
        assert!(text.contains("1: func(test)"), "{text}");
        assert!(
            text.contains("12: line011 example data 012345678901234567890123456789"),
            "reserved first slice lost its last lines:\n{text}"
        );
        let job2_pos = text
            .find("=== [2] slice sample.txt:13-75 ===")
            .expect("missing job 2 header");
        assert!(
            !text[..job2_pos].contains("[truncated"),
            "reserved job 1 should not truncate:\n{}",
            &text[..job2_pos]
        );
        assert!(
            text[job2_pos..].contains("13: line012"),
            "job 2 lost inline preview:\n{}",
            &text[job2_pos..]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mcp_long_call_sends_progress_only_when_asked() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "fastsh_mcp_progress_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&metrics_file);
        let mcp = FastshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer();

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });
        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let msgs = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"sleep 1"},"_meta":{"progressToken":"run-1"}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["sleep 1"]},"_meta":{"progressToken":7}}}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"sleep 1"}}}),
        ];
        for m in msgs {
            w.write_all(serde_json::to_string(&m).unwrap().as_bytes())
                .await
                .unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        w.flush().await.unwrap();

        let mut progress_tokens = Vec::new();
        let mut response_ids = std::collections::HashSet::new();
        while response_ids.len() < 4 {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "MCP server exited early");
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v.get("method").and_then(|m| m.as_str()) == Some("notifications/progress") {
                assert!(v["params"]["progress"].as_f64().unwrap() > 0.0, "{v}");
                progress_tokens.push(v["params"]["progressToken"].clone());
            } else if let Some(id) = v.get("id").and_then(|i| i.as_i64()) {
                response_ids.insert(id);
            }
        }

        drop(w);
        drop(reader);
        let _ = server_task.await;
        writer.shutdown();
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));

        assert!(
            progress_tokens.iter().any(|t| t == "run-1"),
            "missing progress for run-1: {progress_tokens:?}"
        );
        assert!(
            progress_tokens.iter().any(|t| t == 7),
            "missing progress for batch token 7: {progress_tokens:?}"
        );
        assert!(
            progress_tokens.iter().all(|t| t == "run-1" || t == 7),
            "unexpected progress token: {progress_tokens:?}"
        );
    }

    #[tokio::test]
    async fn mcp_search_miss_is_not_error_and_wire_budget_guards_antigravity() {
        let dir = std::env::temp_dir().join(format!(
            "fastsh_mcp_v160_checks_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "hello world\n").unwrap();
        let quote_heavy = format!("[{}]\n", "\"a\\\\b\",".repeat(1_200));
        std::fs::write(dir.join("quotes.json"), &quote_heavy).unwrap();
        let cwd = dir.to_string_lossy().replace('\\', "/");

        let msgs = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"antigravity","version":"2.0"}}}).to_string(),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
            // Ordinary rg miss (exit 1, empty stderr) -> isError must be false
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"rg NEVER_MATCHES_XYZ a.txt","cwd":cwd}}}).to_string(),
            // Batch of ordinary misses -> isError must be false
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["rg NEVER_MATCHES_XYZ a.txt","grep NOPE_123 a.txt"],"cwd":cwd}}}).to_string(),
            // Real error (rg invalid regex, exit 2 + stderr) -> isError must be true
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"rg '[unclosed' a.txt","cwd":cwd}}}).to_string(),
            // Quote-heavy JSON under Antigravity default cap -> json_escaped_len <= 9200
            serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"cat quotes.json","cwd":cwd}}}).to_string(),
        ];
        let refs: Vec<&str> = msgs.iter().map(String::as_str).collect();
        let (resps, _) = run_mcp_client_attribution_test("v160_iserror_wire", &refs).await;

        let r2 = resps.iter().find(|r| r["id"] == 2).unwrap();
        assert_ne!(r2["result"]["isError"], true, "rg miss should not be isError: {r2}");
        let r3 = resps.iter().find(|r| r["id"] == 3).unwrap();
        assert_ne!(r3["result"]["isError"], true, "batch miss should not be isError: {r3}");
        let r4 = resps.iter().find(|r| r["id"] == 4).unwrap();
        assert_eq!(r4["result"]["isError"], true, "rg syntax error must be isError: {r4}");
        let r5 = resps.iter().find(|r| r["id"] == 5).unwrap();
        let text5 = r5["result"]["content"][0]["text"].as_str().unwrap();
        if let Some(rest) = text5.split("full output saved to: ").nth(1) {
            if let Some(p) = rest.split([']', ' ', '\n']).next() {
                let _ = std::fs::remove_file(p);
            }
        }
        assert!(
            output::json_escaped_len(text5) <= output::ANTIGRAVITY_MAX_WIRE_BYTES,
            "quote-heavy Antigravity output exceeded wire cap: {}B",
            output::json_escaped_len(text5)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn prerelease_blocker_regressions_subshell_root_iserror_errorcap_and_session_privacy() {
        // 1. Blocker S1: subshell `(cat) < "$FILE_A"` must NEVER bypass `--root`!
        let base = std::env::temp_dir().join(format!(
            "fastsh_subshell_root_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let root_dir = base.join("root");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        let secret = outside_dir.join("secret.txt");
        std::fs::write(&secret, "TOP_SECRET_SUBSHELL_LEAK\n").unwrap();
        let sec_s = secret.to_string_lossy().replace('\\', "/");
        let root_s = root_dir.to_string_lossy().replace('\\', "/");

        for cmd_b in [
            format!("FILE_A='{sec_s}'; (cat) < \"$FILE_A\""),
            format!("export FILE_A='{sec_s}'; (cat) < \"$FILE_A\""),
        ] {
            let jobs = vec![
                BatchJob {
                    id: Some("a".into()),
                    cmd: "echo hello".into(),
                    cwd: Some(root_s.clone()),
                    timeout_ms: Some(5_000),
                    after: vec![],
                    after_any: vec![],
                    reserve_output_bytes: None,
                },
                BatchJob {
                    id: Some("b".into()),
                    cmd: cmd_b.clone(),
                    cwd: Some(root_s.clone()),
                    timeout_ms: Some(5_000),
                    after: vec!["a".into()],
                    after_any: vec![],
                    reserve_output_bytes: None,
                },
            ];
            let res =
                shell::run_batch_with_opts_cancel(jobs, None, Some(&root_dir), false, None, None)
                    .await;
            let b_res = &res.results[1];
            match b_res {
                Ok(out) => {
                    assert!(
                        !out.stdout.contains("TOP_SECRET_SUBSHELL_LEAK"),
                        "subshell leaked outside --root for `{cmd_b}`: {}",
                        out.stdout
                    );
                    assert_ne!(out.exit_code, 0, "subshell should fail under --root");
                }
                Err(e) => {
                    assert!(
                        e.contains("blocked by --root") || e.contains("dynamic shell redirection"),
                        "unexpected err for `{cmd_b}`: {e}"
                    );
                }
            }
        }

        // 2. Blocker M3: `false && grep` must be isError=true!
        let fake_miss = shell::RunOutput {
            stdout: String::new(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code: 1,
            elapsed_ms: 1,
            elapsed_us: 1000,
            used_builtin: true,
            used_external: false,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: None,
            hint: None,
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        };
        assert!(metrics::is_command_failure("false && grep foo a.txt", &fake_miss));
        assert!(metrics::is_command_failure("grep NEVER a.txt && echo yes", &fake_miss));
        assert!(!metrics::is_command_failure("grep NEVER a.txt", &fake_miss));

        // 3. Blocker M5: error responses respect max_output_bytes and wire cap!
        let capped_err = output::cap_strict_envelope("a".repeat(200), 16);
        assert!(capped_err.len() <= 16, "error bypassed raw cap: {}", capped_err.len());
        let big_bs_err = output::cap_strict_envelope("\\".repeat(6_000), 8_800);
        assert!(
            output::json_escaped_len(&big_bs_err) <= output::ANTIGRAVITY_MAX_WIRE_BYTES,
            "error bypassed wire cap: {}",
            output::json_escaped_len(&big_bs_err)
        );

        // 4. Blocker M7: unknown session action maps to `session:unknown` (zero caller text leak)!
        let ev = metrics::build_session_event("antigravity", "secretToken123", None, 1, 10, true);
        assert_eq!(ev.ops, vec!["session:unknown".to_string()]);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_budget_client_info_never_upgrades_unknown_clients_from_env() {
        let info = |v: serde_json::Value| -> rmcp::model::Implementation {
            serde_json::from_value(v).unwrap()
        };
        let unknown = info(serde_json::json!({"name":"unrecognized-app","version":"1.0"}));
        assert_eq!(resolve_budget_client_info(&unknown), "other");
        let codex = info(serde_json::json!({"name":"codex-mcp-client","version":"1.0"}));
        assert_eq!(resolve_budget_client_info(&codex), "codex");
        let agy = info(serde_json::json!({"name":"antigravity","version":"2.0"}));
        assert_eq!(resolve_budget_client_info(&agy), "antigravity");
    }

    #[test]
    fn mcp_server_instructions_advertise_v2_capabilities_without_stale_denials() {
        let dir = std::env::temp_dir().join(format!("fastsh_info_t_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mcp = FastshMcp::new(Some(dir.clone()));
        let info = mcp.get_info();
        let instr = info
            .instructions
            .as_deref()
            .expect("ServerConfig must carry instructions");
        assert!(
            !instr.contains("no if/for/while"),
            "instructions must not falsely deny supported POSIX loops: {instr}"
        );
        assert!(
            !instr.contains("subset POSIX parser"),
            "instructions must not advertise obsolete subset parser warning: {instr}"
        );
        for required in [
            "for",
            "if",
            "while",
            "case",
            "functions",
            "diff <(...)",
            "slice file#symbol",
            "@N",
        ] {
            assert!(
                instr.contains(required),
                "instructions missing advertised V2 capability '{required}': {instr}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn one_overflowing_result_saves_one_file_and_stays_within_the_wire_limit() {
        let dir = std::env::temp_dir().join(format!("fastsh_one_spill_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let body = "\"\\".repeat(30_000);
        std::fs::write(dir.join("long.txt"), &body).unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        let (out, batch) = {
            let jobs = vec![BatchJob {
                id: None,
                cmd: "cat long.txt".into(),
                cwd: Some(cwd.clone()),
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            }];
            let out = shell::run_command("cat long.txt", Some(&cwd), None)
                .await
                .unwrap();
            let batch =
                shell::run_batch_with_opts_cancel(jobs.clone(), None, None, false, None, None)
                    .await;
            (out, (batch, jobs))
        };
        let cap = output::host_default_run_mtu("antigravity");
        let passes = std::cell::Cell::new(0);
        let paths = std::cell::RefCell::new(std::collections::BTreeSet::new());
        let note = |f: output::FormattedOutput| {
            passes.set(passes.get() + 1);
            for tail in f.text.split("fastsh-out-").skip(1) {
                let end = tail.find(".txt").unwrap_or(0);
                paths.borrow_mut().insert(tail[..end].to_string());
            }
            f
        };
        let run = output::render_within_wire(cap, |b| {
            note(output::format_capped_run_measured_for_cmd(
                &out,
                Some("cat long.txt"),
                b,
                false,
            ))
        });
        assert!(passes.get() > 1, "fixture no longer needs a second pass");
        assert_eq!(paths.borrow().len(), 1, "{:?}", paths.borrow());
        assert!(run.spilled);
        assert_eq!(run.sent_bytes, run.text.len());
        assert!(output::json_escaped_len(&run.text) <= output::ANTIGRAVITY_MAX_WIRE_BYTES);
        let saved = std::env::temp_dir().join(format!(
            "fastsh-out-{}.txt",
            paths.borrow().first().unwrap()
        ));
        assert_eq!(std::fs::read_to_string(&saved).unwrap().trim_end(), body);
        let _ = std::fs::remove_file(saved);

        paths.borrow_mut().clear();
        let batched = output::render_within_wire(cap, |b| {
            note(output::format_budgeted_batch_measured(
                &batch.0, &batch.1, b, false,
            ))
        });
        // A later result never reuses the previous result's file.
        assert_eq!(paths.borrow().len(), 1, "{:?}", paths.borrow());
        assert!(output::json_escaped_len(&batched.text) <= output::ANTIGRAVITY_MAX_WIRE_BYTES);
        let saved = std::env::temp_dir().join(format!(
            "fastsh-out-{}.txt",
            paths.borrow().first().unwrap()
        ));
        assert!(saved.exists());
        let _ = std::fs::remove_file(saved);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_limit_is_on_by_default_and_the_earliest_deadline_wins() {
        for raw in [None, Some(""), Some("-1"), Some("180s"), Some(" 180000 ")] {
            assert_eq!(parse_host_limit(raw), Some(ANTIGRAVITY_CALL_LIMIT), "{raw:?}");
        }
        for raw in ["0", "5000"] {
            assert_eq!(parse_host_limit(Some(raw)), None, "{raw}");
        }
        assert_eq!(
            parse_host_limit(Some("60000")),
            Some(Duration::from_secs(60))
        );

        assert_eq!(timeout_before(None, None), (None, false));
        assert_eq!(timeout_before(None, Some(250_000)), (Some(250_000), false));
        let cutoff = Instant::now() + Duration::from_secs(60);
        assert_eq!(
            timeout_before(Some(cutoff), Some(1_000)),
            (Some(1_000), false)
        );
        for requested in [None, Some(60_001), Some(250_000)] {
            let (ms, by_host) = timeout_before(Some(cutoff), requested);
            assert!(
                by_host && (59_000..=60_000).contains(&ms.unwrap()),
                "{requested:?} {ms:?}"
            );
        }
        // Past the cutoff nothing is launched; a caller's own 0 keeps its meaning.
        assert_eq!(timeout_before(Some(Instant::now()), None), (Some(0), true));
        assert_eq!(
            timeout_before(Some(Instant::now()), Some(0)),
            (Some(0), false)
        );
    }

    #[test]
    fn host_cutoff_needs_a_client_that_names_itself_antigravity() {
        let mut mcp = FastshMcp::new(None);
        let t0 = Instant::now();
        let _ = mcp.budget_client_name.set("antigravity".to_string());
        mcp.host_limit = None;
        assert_eq!(mcp.host_cutoff("antigravity", t0), None);
        mcp.host_limit = Some(Duration::from_secs(180));
        assert_eq!(
            mcp.host_cutoff("antigravity", t0),
            Some(t0 + Duration::from_secs(175))
        );
        assert_eq!(mcp.host_cutoff("other", t0), None);

        let mut other = FastshMcp::new(None);
        other.host_limit = Some(Duration::from_secs(180));
        assert_eq!(other.host_cutoff("antigravity", t0), None);
        let _ = other.budget_client_name.set("codex".to_string());
        assert_eq!(other.host_cutoff("antigravity", t0), None);
    }

    /// Runs `calls` at the same time on one MCP connection whose calls are cut off `cutoff_ms`
    /// after they arrive. Returns (isError, text, seconds until the answer) per call.
    async fn call_with_host_cutoff(
        name: &str,
        client: &str,
        cutoff_ms: u64,
        calls: &[serde_json::Value],
    ) -> Vec<(bool, String, f64)> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let metrics_file =
            std::env::temp_dir().join(format!("fastsh_{name}_{}.jsonl", std::process::id()));
        let mut mcp = FastshMcp::with_metrics_path(None, metrics_file.clone());
        mcp.host_limit = Some(HOST_LIMIT_RESERVE + Duration::from_millis(cutoff_ms));
        let writer = mcp.metrics_writer();
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });
        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);
        let mut msgs = vec![
            serde_json::json!({"jsonrpc":"2.0","id":1000,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":client,"version":"0"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        ];
        for (i, call) in calls.iter().enumerate() {
            msgs.push(
                serde_json::json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":call}),
            );
        }
        for m in msgs {
            w.write_all(format!("{m}\n").as_bytes()).await.unwrap();
        }
        w.flush().await.unwrap();
        let t0 = Instant::now();
        let mut out = vec![(false, String::new(), 0.0); calls.len()];
        let mut missing = calls.len() + 1;
        while missing > 0 {
            let mut line = String::new();
            assert!(
                reader.read_line(&mut line).await.unwrap() > 0,
                "server exited early"
            );
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            let Some(id) = v["id"].as_u64() else { continue };
            missing -= 1;
            if let Some(slot) = out.get_mut(id as usize) {
                let text = v["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .to_string();
                *slot = (
                    v["result"]["isError"] == true,
                    text,
                    t0.elapsed().as_secs_f64(),
                );
            }
        }
        drop(w);
        drop(reader);
        let _ = server_task.await;
        writer.shutdown();
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
        out
    }

    const SLOW: &str = "python -c \"import time; print('EARLY', flush=True); time.sleep(20)\"";
    const NOTICE: &str = "NOT FINISHED: ";

    #[tokio::test(flavor = "multi_thread")]
    async fn host_cutoff_turns_direct_and_script_commands_into_sessions() {
        let run = |cmd: &str, timeout: Option<u64>| serde_json::json!({"name":"run","arguments":{"cmd":cmd,"timeout_ms":timeout}});
        let script = format!("for i in 1 2; do {SLOW}; echo NEXT; done");
        let calls = [
            run(SLOW, None),
            run(&script, Some(250_000)),
            run("echo QUICK", None),
            run("echo FIRST; sleep 20", Some(700)),
        ];
        let res = call_with_host_cutoff("cutoff_run", "antigravity-client", 2_500, &calls).await;
        for (failed, text, secs) in &res[..2] {
            assert!(*failed && text.starts_with(NOTICE), "{text}");
            assert!(text.contains("EARLY") && !text.contains("NEXT"), "{text}");
            assert!(
                text.contains("Do not run it again") && text.contains("wait_for=\"@exit\""),
                "{text}"
            );
            assert!(!text.contains("exit 0") && !text.contains("timed out"), "{text}");
            assert!((2.0..4.5).contains(secs), "answered after {secs} s");
        }
        assert!(!res[2].0 && res[2].1.contains("QUICK") && !res[2].1.contains(NOTICE));
        // The caller's shorter timeout behaves as it always did.
        let (_, text, secs) = &res[3];
        assert!(
            text.contains("FIRST") && !text.contains(NOTICE) && *secs < 2.4,
            "{secs} {text}"
        );

        // Another client has no cutoff even with the switch on.
        let other = call_with_host_cutoff(
            "cutoff_other",
            "codex",
            300,
            &[run("sleep 1; echo DONE", None)],
        )
        .await;
        assert!(!other[0].0 && other[0].1.contains("DONE") && !other[0].1.contains(NOTICE));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn host_cutoff_keeps_finished_batch_results_and_starts_nothing_more() {
        let dir = std::env::temp_dir().join(format!("fastsh_cutoff_batch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cwd = dir.to_string_lossy().into_owned();
        let calls = [
            serde_json::json!({"name":"run_batch","arguments":{"cwd":cwd,"jobs":[
                {"id":"a","cmd":"echo DONE_A"},
                {"id":"b","cmd":SLOW},
                {"id":"c","cmd":"echo ran > c.txt","after":["b"]},
                {"id":"d","cmd":"echo ran > d.txt","after_any":["b"]},
                {"id":"e","cmd":"echo E; sleep 20","timeout_ms":600},
            ]}}),
            serde_json::json!({"name":"run_batch","arguments":{"cwd":cwd,"max_concurrency":1,
                "cmds":["echo DONE_1", "sleep 20", "echo ran > queued.txt"]}}),
            serde_json::json!({"name":"run_batch","arguments":{"cwd":cwd,"cmds":["echo FINE"]}}),
        ];
        let res = call_with_host_cutoff("cutoff_batch", "antigravity-client", 2_500, &calls).await;
        let (failed, text, _) = &res[0];
        assert!(*failed && text.starts_with(NOTICE), "{text}");
        assert!(text.contains("DONE_A") && text.contains("EARLY"), "{text}");
        assert!(
            text.contains("still running: #2 as session s")
                && text.contains("2 ended on their own, 2 not started (#3 #4)"),
            "{text}"
        );
        let (failed, text, _) = &res[1];
        assert!(*failed && text.contains("DONE_1"), "{text}");
        assert!(
            text.contains("still running: #2 as session s")
                && text.contains("1 ended on their own, 1 not started (#3)"),
            "{text}"
        );
        assert!(!res[2].0 && !res[2].1.contains(NOTICE), "{}", res[2].1);
        for file in ["c.txt", "d.txt", "queued.txt"] {
            assert!(
                !dir.join(file).exists(),
                "{file} was written after the cutoff"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_stop_notice_fits_the_response_budget() {
        let notice = host_stop_notice(Duration::from_secs(175), "");
        let render = |b: usize| output::FormattedOutput {
            text: "x\"\\"
                .repeat(9_000)
                .chars()
                .take(if b == 0 { 27_000 } else { b })
                .collect(),
            raw_bytes: 27_000,
            sent_bytes: b,
            spilled: false,
        };
        for cap in [600, 8_800, 16_384] {
            let out = render_with_notice(cap, Some(&notice), render);
            assert!(out.text.starts_with(&notice), "cap {cap}: {}", out.text);
            assert!(out.text.len() <= cap && out.sent_bytes == out.text.len());
        }
        assert!(render_with_notice(0, Some(&notice), render).text.len() > 27_000);
    }

    #[test]
    fn tool_schemas_use_only_what_strict_validators_accept() {
        use serde_json::Value;
        fn check(node: &Value, at: &str) {
            let obj = node
                .as_object()
                .unwrap_or_else(|| panic!("{at}: not a schema object"));
            for key in ["$schema", "$defs", "$ref", "anyOf", "oneOf", "allOf"] {
                assert!(!obj.contains_key(key), "{at}: {key}");
            }
            let ty = obj.get("type").and_then(Value::as_str);
            let ty = ty.unwrap_or_else(|| panic!("{at}: needs one plain type: {node}"));
            let format = obj.get("format").and_then(Value::as_str);
            assert!(
                format.is_none_or(|f| matches!(f, "int32" | "int64")),
                "{at}: {format:?}"
            );
            assert_eq!(ty == "array", obj.contains_key("items"), "{at}");
            if let Some(items) = obj.get("items") {
                check(items, &format!("{at}[]"));
            }
            for (name, prop) in obj
                .get("properties")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                check(prop, &format!("{at}.{name}"));
            }
        }
        let tools = FastshMcp::new(None).tool_router.list_all();
        let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        names.sort_unstable();
        assert_eq!(names, ["run", "run_batch", "session"]);
        for tool in &tools {
            check(&Value::Object((*tool.input_schema).clone()), &tool.name);
        }
        let batch = tools.iter().find(|t| t.name == "run_batch").unwrap();
        let job = &batch.input_schema["properties"]["jobs"]["items"];
        assert_eq!(job["required"], serde_json::json!(["cmd"]));
        assert_eq!(job["properties"]["after"]["items"]["type"], "string");
        let size = serde_json::to_string(&tools).unwrap().len();
        assert!(size <= 6_000, "tools/list grew to {size} bytes");
    }

    #[test]
    fn omitted_and_null_arguments_are_both_accepted() {
        use serde_json::{json, Value};
        let run = |v: Value| serde_json::from_value::<RunArgs>(v).unwrap();
        for args in [
            run(json!({"cmd":"x"})),
            run(
                json!({"cmd":"x","cwd":null,"timeout_ms":null,"compact":null,"max_output_bytes":null}),
            ),
        ] {
            assert!(args.cwd.is_none() && args.timeout_ms.is_none() && args.compact.is_none());
        }
        let batch = json!({"cmds":null,"cwd":null,"fail_fast":null,
            "jobs":[{"cmd":"x","id":null,"cwd":null,"timeout_ms":null,"after":null,"after_any":null,"reserve_output_bytes":null}]});
        let batch = serde_json::from_value::<RunBatchArgs>(batch).unwrap();
        assert!(batch.cmds.is_none() && batch.jobs.unwrap()[0].after.is_none());
        let session =
            json!({"action":"list","id":null,"wait_ms":null,"wait_for":null,"timeout_ms":null});
        assert!(serde_json::from_value::<SessionArgs>(session)
            .unwrap()
            .id
            .is_none());
    }

    #[test]
    fn mcp_parameter_aliases_reject_duplicates_and_invalid_entries() {
        use serde_json::json;

        let r1: RunArgs = serde_json::from_value(json!({"command": "echo hi"})).unwrap();
        assert_eq!(r1.cmd, "echo hi");
        let r2: RunArgs = serde_json::from_value(json!({"CommandLine": "git status"})).unwrap();
        assert_eq!(r2.cmd, "git status");
        assert!(serde_json::from_value::<RunArgs>(json!({"cmd": "a", "command": "b"})).is_err());

        let b1: RunBatchArgs =
            serde_json::from_value(json!({"commands": ["echo a", "echo b"]})).unwrap();
        assert_eq!(b1.cmds.as_ref().map(Vec::len), Some(2));
        let b2: RunBatchArgs = serde_json::from_value(json!({"items": ["echo c"]})).unwrap();
        assert_eq!(b2.cmds.as_ref().map(Vec::len), Some(1));
        let b3: RunBatchArgs = serde_json::from_value(json!({
            "cmds": [
                "echo plain",
                {"cmd": "echo obj", "cwd": "/tmp"},
                {"command": "echo aliased"}
            ]
        }))
        .unwrap();
        let entries = b3.cmds.unwrap();
        assert_eq!(entries.len(), 3);
        assert!(matches!(&entries[0], CmdOrJob::Cmd(s) if s == "echo plain"));
        assert!(matches!(
            &entries[1],
            CmdOrJob::Job(j) if j.cmd == "echo obj" && j.cwd.as_deref() == Some("/tmp")
        ));
        assert!(matches!(&entries[2], CmdOrJob::Job(j) if j.cmd == "echo aliased"));
        assert!(
            serde_json::from_value::<RunBatchArgs>(json!({"cmds": ["a"], "commands": ["b"]}))
                .is_err()
        );

        let s1: SessionArgs =
            serde_json::from_value(json!({"action": "start", "command": "echo s"})).unwrap();
        assert_eq!(s1.cmd.as_deref(), Some("echo s"));
        let s2: SessionArgs =
            serde_json::from_value(json!({"action": "read", "session_id": "s1"})).unwrap();
        assert_eq!(s2.id.as_deref(), Some("s1"));
        assert!(
            serde_json::from_value::<SessionArgs>(json!({"action": "read", "id": "s1", "session_id": "s2"}))
                .is_err()
        );

        for invalid in [json!([42]), json!([{}]), json!([{"cmd": "a", "command": "b"}])] {
            assert!(serde_json::from_value::<RunBatchArgs>(json!({"cmds": invalid})).is_err());
        }
    }

    #[tokio::test]
    async fn mcp_wire_tools_call_accepts_parameter_aliases() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let metrics_file = std::env::temp_dir().join(format!(
            "fastsh-alias-wire-{}-{}.jsonl",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mcp = FastshMcp::with_metrics_path(None, metrics_file.clone());
        let writer = mcp.metrics_writer.clone();

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = mcp.serve(server_io).await.unwrap();
            let _ = svc.waiting().await;
        });

        let (r, mut w) = tokio::io::split(client_io);
        let mut reader = BufReader::new(r);

        let msgs = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"command":"echo run_alias_ok"}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"CommandLine":"echo cl_alias_ok"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_batch","arguments":{"commands":["echo batch_a","echo batch_b"]}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_batch","arguments":{"items":["echo items_ok"]}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["echo str_ok",{"id":"first","cmd":"echo obj_ok"},{"command":"echo obj_alias_ok","after":["first"]}],"jobs":[{"CommandLine":"echo job_ok"}]}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"session","arguments":{"action":"start","command":"echo sess_alias_ok"}}}"#,
        ];
        for m in msgs {
            w.write_all(m.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        w.flush().await.unwrap();

        let mut resps = Vec::new();
        for _ in 0..7 {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            resps.push(serde_json::from_str::<serde_json::Value>(&line).unwrap());
        }

        for (id, expected) in [
            (2, "run_alias_ok"),
            (3, "cl_alias_ok"),
            (4, "batch_b"),
            (5, "items_ok"),
            (6, "str_ok"),
            (6, "obj_ok"),
            (6, "obj_alias_ok"),
            (6, "job_ok"),
        ] {
            let resp = resps.iter().find(|v| v["id"] == id).unwrap();
            assert_ne!(resp["result"]["isError"], true, "call {id} failed: {resp}");
            let text = resp["result"]["content"][0]["text"].as_str().unwrap();
            assert!(text.contains(expected), "call {id} missing {expected}: {text}");
        }

        let start_resp = resps.iter().find(|v| v["id"] == 7).unwrap();
        assert_ne!(start_resp["result"]["isError"], true, "session start failed: {start_resp}");
        let start_text = start_resp["result"]["content"][0]["text"].as_str().unwrap();
        let sess_id = start_text
            .split_whitespace()
            .skip_while(|w| *w != "session")
            .nth(1)
            .expect("missing session id in start output");
        let kill_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "session", "arguments": {"action": "kill", "session_id": sess_id}}
        });
        w.write_all(kill_req.to_string().as_bytes()).await.unwrap();
        w.write_all(b"\n").await.unwrap();
        w.flush().await.unwrap();

        let mut kill_line = String::new();
        reader.read_line(&mut kill_line).await.unwrap();
        let kill_resp: serde_json::Value = serde_json::from_str(&kill_line).unwrap();
        assert_ne!(kill_resp["result"]["isError"], true, "session kill failed: {kill_resp}");

        drop(w);
        drop(reader);
        server_task.await.unwrap();
        writer.shutdown();
        let _ = std::fs::remove_file(&metrics_file);
        let _ = std::fs::remove_file(metrics_file.with_extension("jsonl.lock"));
    }
}
