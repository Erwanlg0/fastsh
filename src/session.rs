use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, WaitTimeoutResult};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use deno_task_shell::parser::{self, CommandInner, PipelineInner, Sequence, Word, WordPart};
use grep_matcher::Matcher;
use grep_regex::{RegexMatcher, RegexMatcherBuilder};

use crate::output;
use crate::runner_win::{self, ChildHooks, ChildMode, ManagedChild, OwnedHandle, PipeSink};
use crate::shell::{self, BatchJob};
use crate::workspace_cache;

const MAX_SESSION_BUF_BYTES: usize = 1024 * 1024;
const EOF_DRAIN_GRACE_MS: u64 = 100;
const MAX_SESSIONS: usize = 32;
const REGEX_SCAN_OVERLAP_BYTES: usize = 2048;

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn wait_timeout_unpoisoned<'a, T>(
    cvar: &Condvar,
    guard: MutexGuard<'a, T>,
    dur: Duration,
) -> (MutexGuard<'a, T>, WaitTimeoutResult) {
    cvar.wait_timeout(guard, dur)
        .unwrap_or_else(|e| e.into_inner())
}

enum WaitForSpec {
    Port(u16),
    Regex(RegexMatcher),
}

enum SessionLaunch {
    Direct(PathBuf, Vec<OsString>, HashMap<OsString, OsString>),
    CmdRaw(String),
}

struct SessionOutputState {
    buf: VecDeque<u8>,
    base_offset: u64,
    exited: bool,
    exit_code: Option<i32>,
    stdout_eof: bool,
    stderr_eof: bool,
    generation: u64,
}

impl SessionOutputState {
    fn is_fully_finished(&self) -> bool {
        self.exited && self.stdout_eof && self.stderr_eof
    }

    fn end_offset(&self) -> u64 {
        self.base_offset.saturating_add(self.buf.len() as u64)
    }

    fn trim_front_utf8_continuations(&mut self) -> usize {
        let mut popped = 0usize;
        while popped < 3 {
            match self.buf.front() {
                Some(&b) if (b & 0b1100_0000) == 0b1000_0000 => {
                    self.buf.pop_front();
                    popped += 1;
                }
                _ => break,
            }
        }
        popped
    }

    fn push_bytes(&mut self, data: &[u8]) {
        self.push_bytes_with_cap(data, MAX_SESSION_BUF_BYTES);
    }

    fn push_bytes_with_cap(&mut self, data: &[u8], cap: usize) {
        if data.is_empty() || cap == 0 {
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        if data.len() >= cap {
            let drop_old = self.buf.len();
            let skip_new = data.len() - cap;
            self.buf.clear();
            self.buf.extend(&data[skip_new..]);
            let extra = self.trim_front_utf8_continuations();
            self.base_offset = self
                .base_offset
                .saturating_add((drop_old + skip_new + extra) as u64);
            return;
        }
        let total = self.buf.len() + data.len();
        if total > cap {
            let drop_n = total - cap;
            self.buf.drain(..drop_n);
            self.buf.extend(data);
            let extra = self.trim_front_utf8_continuations();
            self.base_offset = self.base_offset.saturating_add((drop_n + extra) as u64);
        } else {
            self.buf.extend(data);
        }
    }

    /// Extracts an incremental window starting up to `REGEX_SCAN_OVERLAP_BYTES` before `cursor`,
    /// aligned to a UTF-8 char boundary and (when a newline exists in the overlap) to line start.
    /// Returns `(text, prev_byte_or_nl, end_offset, generation)`.
    fn snapshot_window_from(&self, cursor: u64) -> (String, u8, u64, u64) {
        let end = self.end_offset();
        if self.buf.is_empty() || cursor >= end {
            return (String::new(), b'\n', end, self.generation);
        }
        let raw_from = cursor
            .saturating_sub(REGEX_SCAN_OVERLAP_BYTES as u64)
            .max(self.base_offset);
        let mut start_idx = (raw_from - self.base_offset) as usize;
        let cursor_idx = (cursor.max(self.base_offset) - self.base_offset)
            .min(self.buf.len() as u64) as usize;

        // Skip up to 3 leading UTF-8 continuation bytes so we start on a char boundary.
        let mut skipped = 0usize;
        while start_idx < self.buf.len() && skipped < 3 {
            if (self.buf[start_idx] & 0b1100_0000) == 0b1000_0000 {
                start_idx += 1;
                skipped += 1;
            } else {
                break;
            }
        }

        // Align to a newline inside [start_idx .. cursor_idx] so multi-line `^` anchors stay exact
        // and no ANSI CSI sequence is split across the window start.
        if start_idx > 0 && self.buf[start_idx - 1] != b'\n' {
            if let Some(rel_nl) = (start_idx..cursor_idx).position(|idx| self.buf[idx] == b'\n') {
                start_idx += rel_nl + 1;
            }
        }

        let at_line_start = start_idx == 0 || self.buf[start_idx - 1] == b'\n';
        let prev_byte = if !at_line_start {
            let b = self.buf[start_idx - 1];
            if b.is_ascii() && b != 0x1b { b } else { b'x' }
        } else {
            b'\n'
        };

        let mut bytes = Vec::with_capacity(self.buf.len() - start_idx);
        let (a, b) = self.buf.as_slices();
        if start_idx < a.len() {
            bytes.extend_from_slice(&a[start_idx..]);
            bytes.extend_from_slice(b);
        } else {
            bytes.extend_from_slice(&b[start_idx - a.len()..]);
        }
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        (
            crate::encoding::decode_vec_smart(bytes, pref, true).text,
            prev_byte,
            end,
            self.generation,
        )
    }

    #[cfg(test)]
    fn snapshot_string(&self) -> String {
        if self.buf.is_empty() {
            return String::new();
        }
        let mut bytes = Vec::with_capacity(self.buf.len());
        let (a, b) = self.buf.as_slices();
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        crate::encoding::decode_vec_smart(bytes, pref, true).text
    }

    fn drain_string(&mut self) -> String {
        if self.buf.is_empty() {
            return String::new();
        }
        let len = self.buf.len();
        let bytes: Vec<u8> = self.buf.drain(..).collect();
        self.base_offset = self.base_offset.saturating_add(len as u64);
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        crate::encoding::decode_vec_smart(bytes, pref, true).text
    }
}

struct Session {
    pid: u32,
    job: Arc<OwnedHandle>,
    stdin_write: Arc<Mutex<Option<OwnedHandle>>>,
    shared: Arc<(Mutex<SessionOutputState>, Condvar)>,
    abort_flag: Arc<AtomicBool>,
    shutdown_event: Arc<OwnedHandle>,
    pump_thread: Option<JoinHandle<()>>,
}

type SessionSnapshotRow = (String, u32, Arc<(Mutex<SessionOutputState>, Condvar)>);

/// Manages long-running background sessions separately from one-shot `run` / `run_batch`.
pub struct SessionManager {
    sessions: Mutex<HashMap<String, Session>>,
    next_id: AtomicU64,
    max_sessions: usize,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

fn shutdown_session(mut sess: Session) {
    // Terminate job BEFORE taking stdin_write so any blocked WriteFile unblocks with ERROR_BROKEN_PIPE.
    runner_win::terminate_job(&sess.job, 1);
    sess.abort_flag.store(true, Ordering::Release);
    runner_win::signal_event(&sess.shutdown_event);
    drop(lock_unpoisoned(&sess.stdin_write).take());
    if let Some(handle) = sess.pump_thread.take() {
        let _ = handle.join();
    }
    drop(sess.job);
}

fn is_loopback_port_listening(port: u16, probe_timeout: Duration) -> bool {
    let addr_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let addr_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr_v4, probe_timeout).is_ok()
        || TcpStream::connect_timeout(&addr_v6, probe_timeout).is_ok()
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            max_sessions: MAX_SESSIONS,
        }
    }

    #[cfg(test)]
    fn with_max_sessions(max_sessions: usize) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            max_sessions: max_sessions.max(1),
        }
    }

    fn reap_exited_locked(guard: &mut HashMap<String, Session>) -> Vec<Session> {
        let exited_ids: Vec<String> = guard
            .iter()
            .filter_map(|(id, sess)| {
                let (lock, _) = &*sess.shared;
                let st = lock_unpoisoned(lock);
                if st.exited {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        let mut reaped = Vec::with_capacity(exited_ids.len());
        for id in exited_ids {
            if let Some(sess) = guard.remove(&id) {
                reaped.push(sess);
            }
        }
        reaped
    }

    fn ensure_capacity_before_spawn(&self) -> Result<(), String> {
        let reaped = {
            let mut guard = lock_unpoisoned(&self.sessions);
            if guard.len() < self.max_sessions {
                return Ok(());
            }
            let reaped = Self::reap_exited_locked(&mut guard);
            if guard.len() >= self.max_sessions {
                drop(guard);
                for sess in reaped {
                    shutdown_session(sess);
                }
                return Err(format!(
                    "maximum active sessions ({}) reached; kill or wait for an existing session first",
                    self.max_sessions
                ));
            }
            reaped
        };
        for sess in reaped {
            shutdown_session(sess);
        }
        Ok(())
    }

    pub fn list(&self) -> Result<String, String> {
        let t0 = Instant::now();
        let snap: Vec<SessionSnapshotRow> = {
            let guard = lock_unpoisoned(&self.sessions);
            guard
                .iter()
                .map(|(id, s)| (id.clone(), s.pid, s.shared.clone()))
                .collect()
        };
        let mut rows: Vec<(u64, String, u32, bool, Option<i32>, usize)> =
            Vec::with_capacity(snap.len());
        for (id, pid, shared) in snap {
            let num = id.strip_prefix('s').and_then(|n| n.parse::<u64>().ok()).unwrap_or(u64::MAX);
            let (lock, _) = &*shared;
            let st = lock_unpoisoned(lock);
            rows.push((num, id, pid, st.exited, st.exit_code, st.buf.len()));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let ms = t0.elapsed().as_millis();
        if rows.is_empty() {
            return Ok(format!("no active sessions\n[{ms}ms · 0 sessions]"));
        }
        let mut out = String::new();
        for (_, id, pid, exited, exit_code, buf_len) in &rows {
            let status = if *exited {
                format!("exited {}", exit_code.unwrap_or(1))
            } else {
                "running".to_string()
            };
            out.push_str(&format!("{id} · pid {pid} · {status} · buffered {buf_len}B\n"));
        }
        let plural = if rows.len() == 1 { "" } else { "s" };
        out.push_str(&format!("[{ms}ms · {} session{plural}]", rows.len()));
        Ok(out)
    }

    #[cfg(test)]
    pub fn start_with_root_opts(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<String, String> {
        self.start_with_root_opts_cancel(cmd, cwd, root, wait_for, timeout_ms, None)
    }

    pub fn start_with_root_opts_cancel(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        if is_cancelled(cancel) {
            return Err("session request cancelled".to_string());
        }
        let t0 = Instant::now();
        let resolved_cwd = match (root, cwd) {
            (Some(r), None) => shell::canonicalize_clean(r).unwrap_or_else(|_| r.to_path_buf()),
            (Some(r), Some(raw)) if raw.trim().is_empty() => {
                shell::canonicalize_clean(r).unwrap_or_else(|_| r.to_path_buf())
            }
            (Some(r), Some(raw)) => {
                let p = shell::normalize_windows_path(raw);
                let candidate = if p.is_absolute() { p } else { r.join(p) };
                shell::check_path_within_root(r, &candidate)?
            }
            (None, _) => shell::resolve_cwd(cwd).map_err(|e| e.to_string())?,
        };
        if !resolved_cwd.is_dir() {
            return Err(format!(
                "session cwd is not an existing directory: {}",
                resolved_cwd.display()
            ));
        }

        // Validate wait_for BEFORE spawning so an invalid regex or port:0 never leaks a child.
        let wait_spec = match wait_for {
            Some(pattern) => Some(parse_wait_for(pattern)?),
            None => None,
        };

        if let Some(WaitForSpec::Port(port)) = wait_spec.as_ref() {
            if is_loopback_port_listening(*port, Duration::from_millis(12)) {
                return Err(format!(
                    "port {port} already has an active listener before session start"
                ));
            }
        }

        self.ensure_capacity_before_spawn()?;

        let env = runner_win::cached_process_env();
        let launch = resolve_session_command(cmd, &resolved_cwd, &env)?;

        let mut child = match launch {
            SessionLaunch::Direct(program, args, launch_env) => {
                ManagedChild::spawn(&program, &args, &resolved_cwd, &launch_env)?
            }
            SessionLaunch::CmdRaw(raw_cmd) => {
                ManagedChild::spawn_cmd_raw(&raw_cmd, &resolved_cwd, &env)?
            }
        };
        let pid = child.pid();
        let job = child.job().clone();
        let stdin_h = child.take_stdin_write().expect("stdin_write");
        let abort_flag = Arc::new(AtomicBool::new(false));
        let shutdown_event = Arc::new(runner_win::create_manual_reset_event()?);

        let shared = Arc::new((
            Mutex::new(SessionOutputState {
                buf: VecDeque::with_capacity(4096),
                base_offset: 0,
                exited: false,
                exit_code: None,
                stdout_eof: false,
                stderr_eof: false,
                generation: 0,
            }),
            Condvar::new(),
        ));

        let shared_pump = shared.clone();
        let abort_pump = abort_flag.clone();
        let event_pump = shutdown_event.clone();
        let pump_thread = thread::spawn(move || {
            let mut stdout_sink = PipeSink::stream({
                let sh = shared_pump.clone();
                move |chunk: &[u8]| {
                    let (lock, cvar) = &*sh;
                    let mut guard = lock_unpoisoned(lock);
                    guard.push_bytes(chunk);
                    cvar.notify_all();
                }
            });
            let mut stderr_sink = PipeSink::stream({
                let sh = shared_pump.clone();
                move |chunk: &[u8]| {
                    let (lock, cvar) = &*sh;
                    let mut guard = lock_unpoisoned(lock);
                    guard.push_bytes(chunk);
                    cvar.notify_all();
                }
            });
            let mut on_exit = {
                let sh = shared_pump.clone();
                move |code: i32| {
                    let (lock, cvar) = &*sh;
                    let mut guard = lock_unpoisoned(lock);
                    guard.exited = true;
                    guard.exit_code = Some(code);
                    guard.generation = guard.generation.wrapping_add(1);
                    cvar.notify_all();
                }
            };
            let mut on_stdout_eof = {
                let sh = shared_pump.clone();
                move || {
                    let (lock, cvar) = &*sh;
                    let mut guard = lock_unpoisoned(lock);
                    guard.stdout_eof = true;
                    guard.generation = guard.generation.wrapping_add(1);
                    cvar.notify_all();
                }
            };
            let mut on_stderr_eof = {
                let sh = shared_pump.clone();
                move || {
                    let (lock, cvar) = &*sh;
                    let mut guard = lock_unpoisoned(lock);
                    guard.stderr_eof = true;
                    guard.generation = guard.generation.wrapping_add(1);
                    cvar.notify_all();
                }
            };

            let outcome = child.drive(
                ChildMode::Session,
                &mut stdout_sink,
                &mut stderr_sink,
                None,
                (&abort_pump, Some(&event_pump)),
                ChildHooks {
                    on_primary_exit: Some(&mut on_exit),
                    on_stdout_eof: Some(&mut on_stdout_eof),
                    on_stderr_eof: Some(&mut on_stderr_eof),
                },
            );
            drop(child);

            let (lock, cvar) = &*shared_pump;
            let mut guard = lock_unpoisoned(lock);
            if !guard.exited {
                guard.exited = true;
                guard.exit_code = Some(outcome.exit_code);
            }
            guard.stdout_eof = true;
            guard.stderr_eof = true;
            guard.generation = guard.generation.wrapping_add(1);
            cvar.notify_all();
        });

        let id = format!("s{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let session = Session {
            pid,
            job,
            stdin_write: Arc::new(Mutex::new(Some(stdin_h))),
            shared: shared.clone(),
            abort_flag,
            shutdown_event,
            pump_thread: Some(pump_thread),
        };

        // Register session BEFORE `wait_for` so concurrent list/drop/capacity checks see it.
        let mut reaped_for_cap = Vec::new();
        let rejected_session: Option<Session> = {
            let mut guard = lock_unpoisoned(&self.sessions);
            if guard.len() >= self.max_sessions {
                reaped_for_cap = Self::reap_exited_locked(&mut guard);
            }
            if guard.len() >= self.max_sessions {
                Some(session)
            } else {
                guard.insert(id.clone(), session);
                None
            }
        };
        for old_sess in reaped_for_cap {
            shutdown_session(old_sess);
        }
        if let Some(rejected) = rejected_session {
            shutdown_session(rejected);
            return Err(format!(
                "maximum active sessions ({}) reached; kill or wait for an existing session first",
                self.max_sessions
            ));
        }

        let (initial_output, exited, exit_code, matched) = if let Some(spec) = wait_spec.as_ref() {
            let cap_ms = timeout_ms.unwrap_or(10_000).clamp(50, 30_000);
            wait_for_session_condition(&shared, spec, cap_ms, None, cancel)
        } else {
            let cap_ms = timeout_ms.unwrap_or(50).min(5_000);
            wait_until_output_or_exit(&shared, cap_ms, cancel)
        };
        if is_cancelled(cancel) {
            let _ = self.kill(&id);
            return Err("session request cancelled".to_string());
        }

        let ms = t0.elapsed().as_millis();
        let status = format_session_status(
            &id,
            Some(pid),
            exited,
            exit_code,
            wait_for.is_some() && !matched,
        );
        let header = format!("session {id} started (pid {pid})\n");
        let footer = format!("[{ms}ms · session {id} · {status}]");
        let max_bytes = output::configured_max_output_bytes(output::DEFAULT_RUN_MAX_OUTPUT_BYTES);
        let clean = if max_bytes == 0 {
            initial_output
        } else {
            output::cap_mcp_output(
                initial_output,
                max_bytes.saturating_sub(header.len() + footer.len() + 2).max(256),
            )
        };
        let mut out = header;
        if !clean.is_empty() {
            out.push_str(&clean);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(&footer);
        Ok(out)
    }

    #[cfg(test)]
    pub fn read_opts(
        &self,
        id: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<String, String> {
        self.read_opts_cancel(id, wait_ms, wait_for, timeout_ms, None)
    }

    pub fn read_opts_cancel(
        &self,
        id: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        let t0 = Instant::now();
        let wait_spec = match wait_for {
            Some(pattern) => Some(parse_wait_for(pattern)?),
            None => None,
        };
        let shared = {
            let guard = lock_unpoisoned(&self.sessions);
            let sess = guard
                .get(id)
                .ok_or_else(|| format!("unknown session '{id}'"))?;
            sess.shared.clone()
        };

        let (text, exited, exit_code, matched) = if let Some(spec) = wait_spec.as_ref() {
            let cap_ms = timeout_ms.or(wait_ms).unwrap_or(10_000).clamp(50, 30_000);
            wait_for_session_condition(&shared, spec, cap_ms, None, cancel)
        } else {
            let wait_cap = wait_ms.or(timeout_ms).unwrap_or(0).min(10_000);
            wait_until_output_or_exit(&shared, wait_cap, cancel)
        };
        if is_cancelled(cancel) {
            return Err("session request cancelled".to_string());
        }

        let ms = t0.elapsed().as_millis();
        let status = format_session_status(
            id,
            None,
            exited,
            exit_code,
            wait_for.is_some() && !matched,
        );
        let footer = format!("[{ms}ms · session {id} · {status}]");
        let max_bytes = output::configured_max_output_bytes(output::DEFAULT_RUN_MAX_OUTPUT_BYTES);
        let clean = if max_bytes == 0 {
            text
        } else {
            output::cap_mcp_output(
                text,
                max_bytes.saturating_sub(footer.len() + 2).max(256),
            )
        };
        let mut out = String::new();
        if !clean.is_empty() {
            out.push_str(&clean);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(&footer);
        Ok(out)
    }

    #[cfg(test)]
    pub fn write(&self, id: &str, input: &str) -> Result<String, String> {
        self.write_opts_cancel(id, input, None, None, None, None)
    }

    #[cfg(test)]
    pub fn write_opts(
        &self,
        id: &str,
        input: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<String, String> {
        self.write_opts_cancel(id, input, wait_ms, wait_for, timeout_ms, None)
    }

    pub fn write_opts_cancel(
        &self,
        id: &str,
        input: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        let t0 = Instant::now();
        let wait_spec = match wait_for {
            Some(pattern) => Some(parse_wait_for(pattern)?),
            None => None,
        };
        let (stdin_arc, shared) = {
            let guard = lock_unpoisoned(&self.sessions);
            let sess = guard
                .get(id)
                .ok_or_else(|| format!("unknown session '{id}'"))?;
            (sess.stdin_write.clone(), sess.shared.clone())
        };
        let start_cursor = lock_unpoisoned(&shared.0).end_offset();
        {
            let stdin_guard = lock_unpoisoned(&stdin_arc);
            let stdin_h = stdin_guard
                .as_ref()
                .ok_or_else(|| format!("session '{id}' stdin is closed"))?;
            runner_win::write_all_handle(stdin_h, input.as_bytes())?;
        }

        if wait_for.is_none() && wait_ms.is_none() && timeout_ms.is_none() {
            let ms = t0.elapsed().as_millis();
            return Ok(format!(
                "wrote {} bytes to session {id}\n[{ms}ms · session {id} · wrote {} bytes]",
                input.len(),
                input.len()
            ));
        }

        let (text, exited, exit_code, matched) = if let Some(spec) = wait_spec.as_ref() {
            let cap_ms = timeout_ms.or(wait_ms).unwrap_or(10_000).clamp(50, 30_000);
            wait_for_session_condition(&shared, spec, cap_ms, Some(start_cursor), cancel)
        } else {
            let wait_cap = wait_ms.or(timeout_ms).unwrap_or(200).min(10_000);
            wait_until_output_or_exit(&shared, wait_cap, cancel)
        };
        if is_cancelled(cancel) {
            return Err("session request cancelled".to_string());
        }

        let ms = t0.elapsed().as_millis();
        let status = format_session_status(
            id,
            None,
            exited,
            exit_code,
            wait_for.is_some() && !matched,
        );
        let footer = format!("[{ms}ms · session {id} · {status}]");
        let max_bytes = output::configured_max_output_bytes(output::DEFAULT_RUN_MAX_OUTPUT_BYTES);
        let clean = if max_bytes == 0 {
            text
        } else {
            output::cap_mcp_output(
                text,
                max_bytes.saturating_sub(footer.len() + 2).max(256),
            )
        };
        let mut out = String::new();
        if !clean.is_empty() {
            out.push_str(&clean);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(&footer);
        Ok(out)
    }

    pub fn kill(&self, id: &str) -> Result<String, String> {
        let t0 = Instant::now();
        let sess = {
            let mut guard = lock_unpoisoned(&self.sessions);
            guard
                .remove(id)
                .ok_or_else(|| format!("unknown session '{id}'"))?
        };

        let pid = sess.pid;
        let shared = sess.shared.clone();
        shutdown_session(sess);

        let tail = {
            let (lock, _) = &*shared;
            let mut guard = lock_unpoisoned(lock);
            guard.drain_string()
        };
        let ms = t0.elapsed().as_millis();
        let footer = format!("session {id} (pid {pid}) killed\n[{ms}ms · session {id} killed]");
        let max_bytes = output::configured_max_output_bytes(output::DEFAULT_RUN_MAX_OUTPUT_BYTES);
        let clean_tail = if max_bytes == 0 {
            tail
        } else {
            output::cap_mcp_output(
                tail,
                max_bytes.saturating_sub(footer.len() + 2).max(256),
            )
        };

        let mut out = String::new();
        if !clean_tail.is_empty() {
            out.push_str(&clean_tail);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(&footer);
        Ok(out)
    }
}

fn format_session_status(
    id: &str,
    pid: Option<u32>,
    exited: bool,
    exit_code: Option<i32>,
    wait_for_timed_out: bool,
) -> String {
    match (exited, exit_code, wait_for_timed_out, pid) {
        (true, code, _, _) => format!("exited {}", code.unwrap_or(1)),
        (false, _, true, Some(p)) => format!(
            "pid {p} · wait_for timed out — session still running; call session(action=\"kill\", id=\"{id}\") to stop"
        ),
        (false, _, true, None) => format!(
            "running · wait_for timed out — session still running; call session(action=\"kill\", id=\"{id}\") to stop"
        ),
        (false, _, false, Some(p)) => format!("pid {p}"),
        (false, _, false, None) => "running".to_string(),
    }
}

fn parse_wait_for(wait_for: &str) -> Result<WaitForSpec, String> {
    if let Some(port_str) = wait_for.strip_prefix("port:") {
        let port: u16 = port_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid port in wait_for '{wait_for}'"))?;
        if port == 0 {
            return Err("invalid port 0 in wait_for".to_string());
        }
        return Ok(WaitForSpec::Port(port));
    }
    let matcher = RegexMatcherBuilder::new()
        .multi_line(true)
        .crlf(true)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(2 * 1024 * 1024)
        .build(wait_for)
        .map_err(|e| format!("invalid wait_for regex '{wait_for}': {e}"))?;
    Ok(WaitForSpec::Regex(matcher))
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn drain_eof_grace<'a>(
    mut guard: std::sync::MutexGuard<'a, SessionOutputState>,
    cvar: &Condvar,
    cancel: Option<&AtomicBool>,
) -> std::sync::MutexGuard<'a, SessionOutputState> {
    if guard.exited && !(guard.stdout_eof && guard.stderr_eof) && !is_cancelled(cancel) {
        let drain_dl = Instant::now() + Duration::from_millis(EOF_DRAIN_GRACE_MS);
        while !(guard.stdout_eof && guard.stderr_eof) && !is_cancelled(cancel) {
            let now = Instant::now();
            if now >= drain_dl {
                break;
            }
            let (ng, wr) = wait_timeout_unpoisoned(cvar, guard, drain_dl.duration_since(now));
            guard = ng;
            if wr.timed_out() {
                break;
            }
        }
    }
    guard
}

fn wait_until_output_or_exit(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    wait_cap_ms: u64,
    cancel: Option<&AtomicBool>,
) -> (String, bool, Option<i32>, bool) {
    let (lock, cvar) = &**shared;
    let mut guard = lock_unpoisoned(lock);
    if wait_cap_ms > 0 {
        let deadline = Instant::now() + Duration::from_millis(wait_cap_ms);
        while guard.buf.is_empty() && !guard.is_fully_finished() && !is_cancelled(cancel) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let step = if cancel.is_some() {
                deadline.duration_since(now).min(Duration::from_millis(25))
            } else {
                deadline.duration_since(now)
            };
            let (ng, _) = wait_timeout_unpoisoned(cvar, guard, step);
            guard = ng;
        }
    }
    let mut guard = drain_eof_grace(guard, cvar, cancel);
    (guard.drain_string(), guard.exited, guard.exit_code, true)
}

fn wait_for_session_condition(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    spec: &WaitForSpec,
    cap_ms: u64,
    start_cursor: Option<u64>,
    cancel: Option<&AtomicBool>,
) -> (String, bool, Option<i32>, bool) {
    let deadline = Instant::now() + Duration::from_millis(cap_ms);
    let (lock, cvar) = &**shared;

    match spec {
        WaitForSpec::Port(port) => {
            let addr_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
            let addr_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, *port));
            let mut connected = false;
            loop {
                if is_cancelled(cancel) {
                    break;
                }
                // Check exited state BEFORE probing loopback so a process that died on EADDRINUSE
                // cannot match a pre-existing or external listener.
                {
                    let guard = lock_unpoisoned(lock);
                    if guard.exited {
                        break;
                    }
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let probe_timeout = rem.min(Duration::from_millis(10)).max(Duration::from_millis(1));
                let v4_ok = TcpStream::connect_timeout(&addr_v4, probe_timeout).is_ok();
                let v6_ok = if !v4_ok && !is_cancelled(cancel) {
                    let rem_v6 = deadline.saturating_duration_since(Instant::now());
                    let exited = lock_unpoisoned(lock).exited;
                    if exited || rem_v6.is_zero() {
                        false
                    } else {
                        let t6 = rem_v6.min(Duration::from_millis(10)).max(Duration::from_millis(1));
                        TcpStream::connect_timeout(&addr_v6, t6).is_ok()
                    }
                } else {
                    false
                };
                if v4_ok || v6_ok {
                    let guard = lock_unpoisoned(lock);
                    if !guard.exited {
                        connected = true;
                    }
                    break;
                }
                let now = Instant::now();
                if now >= deadline || is_cancelled(cancel) {
                    break;
                }
                let next_probe = (now + Duration::from_millis(25)).min(deadline);
                let mut guard = lock_unpoisoned(lock);
                while !guard.exited && !is_cancelled(cancel) {
                    let cur = Instant::now();
                    if cur >= next_probe {
                        break;
                    }
                    let (ng, wr) =
                        wait_timeout_unpoisoned(cvar, guard, next_probe.duration_since(cur));
                    guard = ng;
                    if wr.timed_out() {
                        break;
                    }
                }
                if guard.exited || is_cancelled(cancel) || Instant::now() >= deadline {
                    break;
                }
            }
            let mut guard = drain_eof_grace(lock_unpoisoned(lock), cvar, cancel);
            (guard.drain_string(), guard.exited, guard.exit_code, connected)
        }
        WaitForSpec::Regex(matcher) => {
            let matched;
            let mut guard = lock_unpoisoned(lock);
            let mut scan_cursor = start_cursor
                .unwrap_or(guard.base_offset)
                .max(guard.base_offset);
            let mut last_gen: Option<u64> = None;
            loop {
                if is_cancelled(cancel) {
                    matched = false;
                    break;
                }
                let current_gen = guard.generation;
                if last_gen != Some(current_gen) {
                    let (snap, prev_byte, end_offset, snap_gen) =
                        guard.snapshot_window_from(scan_cursor);
                    last_gen = Some(snap_gen);
                    if !snap.is_empty() {
                        drop(guard);
                        let cleaned = output::strip_ansi(&snap);
                        let is_hit = if prev_byte == b'\n' {
                            matcher.is_match(cleaned.as_bytes()).unwrap_or(false)
                        } else {
                            let mut guarded = Vec::with_capacity(cleaned.len() + 1);
                            guarded.push(prev_byte);
                            guarded.extend_from_slice(cleaned.as_bytes());
                            matcher
                                .find_at(&guarded, 1)
                                .ok()
                                .flatten()
                                .is_some()
                        };
                        if is_hit {
                            matched = true;
                            guard = lock_unpoisoned(lock);
                            break;
                        }
                        scan_cursor = end_offset;
                        guard = lock_unpoisoned(lock);
                        if guard.generation != snap_gen {
                            continue;
                        }
                    } else {
                        scan_cursor = end_offset;
                    }
                }
                if guard.is_fully_finished() {
                    matched = false;
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    matched = false;
                    break;
                }
                let rem = deadline.saturating_duration_since(now);
                let wait_step = if cancel.is_some() {
                    rem.min(Duration::from_millis(25))
                } else {
                    rem
                };
                let (ng, _) = wait_timeout_unpoisoned(cvar, guard, wait_step);
                guard = ng;
            }
            (guard.drain_string(), guard.exited, guard.exit_code, matched)
        }
    }
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        let drained: Vec<Session> = {
            let mut guard = lock_unpoisoned(&self.sessions);
            guard.drain().map(|(_, s)| s).collect()
        };
        for sess in drained {
            shutdown_session(sess);
        }
    }
}

fn get_env_case_insensitive(env: &HashMap<OsString, OsString>, key: &str) -> Option<String> {
    env.iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(key))
        .map(|(_, v)| v.to_string_lossy().into_owned())
}

fn set_env_case_insensitive(env: &mut HashMap<OsString, OsString>, key: &str, val: &str) {
    let existing: Vec<OsString> = env
        .keys()
        .filter(|k| k.to_string_lossy().eq_ignore_ascii_case(key))
        .cloned()
        .collect();
    for k in existing {
        env.remove(&k);
    }
    env.insert(OsString::from(key), OsString::from(val));
}

fn eval_session_word(word: &Word, env: &HashMap<OsString, OsString>) -> Option<String> {
    let mut s = String::new();
    for part in word.parts() {
        match part {
            WordPart::Text(t) => s.push_str(t),
            WordPart::Quoted(inner) => {
                for p in inner {
                    match p {
                        WordPart::Text(t) => s.push_str(t),
                        WordPart::Variable(name) => {
                            if let Some(val) = get_env_case_insensitive(env, name) {
                                s.push_str(&val);
                            }
                        }
                        _ => return None,
                    }
                }
            }
            WordPart::Variable(name) => {
                if let Some(val) = get_env_case_insensitive(env, name) {
                    s.push_str(&val);
                }
            }
            _ => return None,
        }
    }
    Some(s)
}

fn try_session_args(words: &[Word], env: &HashMap<OsString, OsString>) -> Option<Vec<String>> {
    let mut out = Vec::with_capacity(words.len());
    for w in words {
        out.push(eval_session_word(w, env)?);
    }
    Some(out)
}

fn is_valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && !key.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn resolve_session_command(
    cmd: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<SessionLaunch, String> {
    let normalized = shell::preprocess_command(cmd);
    if let Ok(list) = parser::parse(&normalized) {
        if list.items.len() == 1 && !list.items[0].is_async {
            match &list.items[0].sequence {
                Sequence::ShellVar(_) => {
                    return Err(
                        "session command has environment assignments without an executable"
                            .to_string(),
                    );
                }
                Sequence::Pipeline(p) => {
                    if !p.negated {
                        if let PipelineInner::Command(c) = &p.inner {
                            if c.redirect.is_some() {
                                if let CommandInner::Simple(s) = &c.inner {
                                    if !s.env_vars.is_empty() {
                                        return Err(
                                            "session command combines inline `KEY=VAL` env assignments with shell redirection (not supported by cmd.exe fallback); pass env vars without redirection (stdout/stderr are already captured by session)"
                                                .to_string(),
                                        );
                                    }
                                }
                            } else {
                                if let CommandInner::Simple(s) = &c.inner {
                                    if s.args.is_empty() {
                                        if !s.env_vars.is_empty() {
                                            return Err(
                                                "session command has environment assignments without an executable"
                                                    .to_string(),
                                            );
                                        }
                                    } else {
                                        let mut eff_env = env.clone();
                                        let mut env_eval_ok = true;
                                        for ev in &s.env_vars {
                                            if let Some(val) = eval_session_word(&ev.value, &eff_env) {
                                                set_env_case_insensitive(&mut eff_env, &ev.name, &val);
                                            } else {
                                                env_eval_ok = false;
                                                break;
                                            }
                                        }
                                        if env_eval_ok {
                                            if let Some(mut parts) = try_session_args(&s.args, &eff_env) {
                                                if parts[0].eq_ignore_ascii_case("env")
                                                    && parts.len() > 1
                                                    && parts[1]
                                                        .split_once('=')
                                                        .is_some_and(|(k, _)| is_valid_env_key(k))
                                                {
                                                    let mut idx = 1usize;
                                                    while idx < parts.len() {
                                                        if let Some((k, v)) = parts[idx].split_once('=')
                                                        {
                                                            if is_valid_env_key(k) {
                                                                set_env_case_insensitive(
                                                                    &mut eff_env,
                                                                    k,
                                                                    v,
                                                                );
                                                                idx += 1;
                                                                continue;
                                                            }
                                                        }
                                                        break;
                                                    }
                                                    if idx >= parts.len() {
                                                        return Err(
                                                            "session command has environment assignments without an executable"
                                                                .to_string(),
                                                        );
                                                    }
                                                    parts.drain(..idx);
                                                }
                                                let prog = runner_win::resolve_executable(
                                                    OsStr::new(&parts[0]),
                                                    cwd,
                                                    &eff_env,
                                                )?;
                                                let args: Vec<OsString> = parts
                                                    .into_iter()
                                                    .skip(1)
                                                    .map(OsString::from)
                                                    .collect();
                                                return Ok(SessionLaunch::Direct(prog, args, eff_env));
                                            }
                                        }
                                        if !s.env_vars.is_empty() {
                                            return Err(
                                                "session command with env assignments contains unsupported shell expansion"
                                                    .to_string(),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Sequence::BooleanList(_) => {}
            }
        }
    }

    Ok(SessionLaunch::CmdRaw(cmd.to_string()))
}

struct DoctorTempFixture {
    path: PathBuf,
}

impl DoctorTempFixture {
    fn create() -> Option<Self> {
        static DOCTOR_SEQ: AtomicU64 = AtomicU64::new(1);
        let pid = std::process::id();
        let seq = DOCTOR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fastsh_doctor_{pid}_{seq}"));
        let _ = std::fs::remove_dir_all(&dir);
        let sub = dir.join("src");
        std::fs::create_dir_all(&sub).ok()?;
        std::fs::write(
            sub.join("main.rs"),
            "fn main() {\n    println!(\"fastsh doctor probe\");\n}\n",
        )
        .ok()?;
        std::fs::write(
            sub.join("lib.rs"),
            "pub const NAME: &str = \"fastsh\";\npub fn check() -> bool { true }\n",
        )
        .ok()?;
        std::fs::write(
            dir.join("README.md"),
            "# fastsh fixture\nDisposable probe directory for fastsh doctor.\n",
        )
        .ok()?;
        Some(Self { path: dir })
    }
}

impl Drop for DoctorTempFixture {
    fn drop(&mut self) {
        workspace_cache::global().unwatch_root(&self.path);
        workspace_cache::global().invalidate_tree(&self.path);
        if let Ok(canon) = shell::canonicalize_clean(&self.path) {
            if canon != self.path {
                workspace_cache::global().unwatch_root(&canon);
                workspace_cache::global().invalidate_tree(&canon);
            }
        }
        for attempt in 0..10 {
            match std::fs::remove_dir_all(&self.path) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(_) if attempt + 1 < 10 => {
                    std::thread::sleep(Duration::from_millis(10 * (attempt + 1)));
                }
                Err(_) => break,
            }
        }
    }
}

/// Runs a ~1-second latency profiler + Windows 11 Dev Drive & tool check.
pub async fn run_doctor() -> String {
    let total_start = Instant::now();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let exe_path = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let mut report = String::new();
    report.push_str("fastsh doctor\n");
    report.push_str("=============\n");
    report.push_str(&format!("Binary:   {exe_path}\n"));
    report.push_str(&format!("OS / CPU: Windows · {cpus} logical threads\n"));
    report.push_str(&format!("CWD:      {}\n", cwd.display()));
    report.push_str(&format!("Web search: {}\n", crate::web::search_provider_status()));

    if let Some((root, fs_name, is_refs)) = runner_win::inspect_volume(&cwd) {
        if is_refs {
            report.push_str(&format!(
                "Storage:  {root} ({fs_name} Dev Drive — optimal for fast builds & Defender async scan)\n"
            ));
        } else {
            report.push_str(&format!(
                "Storage:  {root} ({fs_name} — tip: a Windows 11 ReFS Dev Drive or Defender folder exclusion cuts antivirus scan pauses on tiny spawns)\n"
            ));
        }
    }

    // Isolate all filesystem probes inside a tiny disposable temp fixture so `fastsh doctor`
    // never triggers repo-wide `rg` or `ls` walks on arbitrary `cwd`.
    let fixture = DoctorTempFixture::create();
    let probe_cwd: Option<String> = fixture
        .as_ref()
        .map(|f| f.path.to_string_lossy().into_owned())
        .or_else(|| Some(std::env::temp_dir().to_string_lossy().into_owned()));
    let probe_cwd_ref = probe_cwd.as_deref();

    // Warmup
    let _ = shell::run_command("echo ok", probe_cwd_ref, None).await;

    // 1. Built-in latency (5 runs)
    let mut builtin_samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let t = Instant::now();
        let _ = shell::run_command("echo ok", probe_cwd_ref, None).await;
        builtin_samples.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    builtin_samples.sort_by(|a, b| a.total_cmp(b));
    let builtin_med = builtin_samples[2];

    // 2. Built-in 12x parallel burst (against tiny disposable fixture)
    let jobs: Vec<BatchJob> = (0..12)
        .map(|_| BatchJob {
            id: None,
            cmd: "ls . | wc -l".to_string(),
            cwd: probe_cwd.clone(),
            timeout_ms: None,
            after: Vec::new(),
            after_any: Vec::new(),
        })
        .collect();
    let burst_out = shell::run_batch(jobs, None).await;

    // 2b. Piped rg self-check & 6x parallel rg (cold vs warm cache on tiny disposable fixture)
    let pipe_rg = shell::run_command("echo fastsh_ok | rg fastsh_ok", probe_cwd_ref, None).await;
    let pipe_ok = pipe_rg
        .map(|o| o.exit_code == 0 && o.stdout.trim() == "fastsh_ok")
        .unwrap_or(false);
    let rg_jobs: Vec<BatchJob> = (0..6)
        .map(|_| BatchJob {
            id: None,
            cmd: "rg -c \"fastsh\" .".to_string(),
            cwd: probe_cwd.clone(),
            timeout_ms: Some(5000),
            after: Vec::new(),
            after_any: Vec::new(),
        })
        .collect();
    let rg_cold = shell::run_batch(rg_jobs.clone(), None).await;
    let rg_warm = shell::run_batch(rg_jobs, None).await;

    let temp_cwd = std::env::temp_dir().to_string_lossy().into_owned();
    let temp_cwd_ref = Some(temp_cwd.as_str());

    // 3. External native spawn latency (5 runs — run in temp_dir so child CWD handles never lock `fixture`)
    let mut ext_samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let t = Instant::now();
        let _ = shell::run_command("cmd /c exit 0", temp_cwd_ref, None).await;
        ext_samples.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    ext_samples.sort_by(|a, b| a.total_cmp(b));
    let ext_med = ext_samples[2];

    // 4. PowerShell 5.1 baseline (1 run — run in temp_dir so powershell/conhost handles never lock `fixture`)
    let ps_t = Instant::now();
    let ps_res = shell::run_command(
        "powershell -NoProfile -NonInteractive -Command exit 0",
        temp_cwd_ref,
        Some(5000),
    )
    .await;
    let ps_ms = ps_t.elapsed().as_secs_f64() * 1000.0;
    let ps_note = match ps_res {
        Ok(o) if o.exit_code == 0 => {
            let ratio = ps_ms / builtin_med.max(0.05);
            format!("{ps_ms:.1} ms ({ratio:.0}x slower than fastsh built-in)")
        }
        _ => "unavailable".to_string(),
    };

    let (tc, ec, lb, hits, misses) = workspace_cache::global().stats_summary();
    drop(fixture);

    report.push_str("\nLatency check:\n");
    report.push_str(&format!("  built-in (echo ok, median of 5): {builtin_med:.2} ms\n"));
    report.push_str(&format!(
        "  built-in 12x parallel burst:       {} ms\n",
        burst_out.total_elapsed_ms
    ));
    report.push_str(&format!(
        "  6x parallel rg (cold -> warm):     {} ms -> {} ms\n",
        rg_cold.total_elapsed_ms, rg_warm.total_elapsed_ms
    ));
    report.push_str(&format!(
        "  piped `| rg` self-test:            {}\n",
        if pipe_ok { "PASS" } else { "FAIL" }
    ));
    report.push_str(&format!("  external (cmd /c exit, median 5):  {ext_med:.2} ms\n"));
    report.push_str(&format!("  powershell 5.1 (-NoProfile):       {ps_note}\n"));
    report.push_str(&format!(
        "  workspace cache:                   enabled={} (trees={}, entries={}, lru={}KB, hits={}, misses={})\n",
        workspace_cache::global().is_enabled(),
        tc,
        ec,
        lb / 1024,
        hits,
        misses
    ));

    report.push_str("\nTools on PATH:\n");
    for tool in ["git", "python", "node", "cargo"] {
        match which::which(tool) {
            Ok(p) => report.push_str(&format!("  {tool:<7} -> {}\n", p.display())),
            Err(_) => report.push_str(&format!("  {tool:<7} -> not found\n")),
        }
    }

    let total_ms = total_start.elapsed().as_millis();
    report.push_str(&format!("\n[{total_ms}ms · doctor]"));
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_start_wait_for_banner_and_kill_work() {
        let mgr = SessionManager::new();
        let out = mgr
            .start_with_root_opts(
                "cmd /c echo BEFORE_TOKEN & ping -n 2 127.0.0.1 >nul",
                None,
                None,
                Some("BEFORE_TOKEN"),
                Some(3000),
            )
            .unwrap();
        assert!(out.contains("BEFORE_TOKEN"));
        assert!(!out.contains("wait_for timed out"));
        let id = out
            .split_whitespace()
            .nth(1)
            .expect("session id")
            .to_string();
        let killed = mgr.kill(&id).unwrap();
        assert!(killed.contains("killed"));
    }

    #[test]
    fn kill_unblocks_full_stdin_pipe_writer_without_deadlock() {
        let mgr = Arc::new(SessionManager::new());
        let out = mgr
            .start_with_root_opts(
                "cmd /c ping -n 4 127.0.0.1 >nul",
                None,
                None,
                None,
                Some(200),
            )
            .unwrap();
        let id = out
            .split_whitespace()
            .nth(1)
            .expect("session id")
            .to_string();

        let mgr_writer = mgr.clone();
        let id_writer = id.clone();
        let writer_handle = thread::spawn(move || {
            let big = "x".repeat(128 * 1024);
            mgr_writer.write(&id_writer, &big)
        });

        thread::sleep(Duration::from_millis(120));
        let t0 = Instant::now();
        let killed = mgr.kill(&id).unwrap();
        assert!(killed.contains("killed"));
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "kill took too long ({:?})",
            t0.elapsed()
        );
        let write_res = writer_handle.join().unwrap();
        assert!(write_res.is_err(), "expected blocked write to fail once killed");
    }

    #[test]
    fn wait_for_port_rejects_preexisting_listener_and_exited_process_never_false_matches() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mgr = SessionManager::new();

        // Pre-existing listener must fail before spawning.
        let err = mgr
            .start_with_root_opts(
                "cmd /c echo should_not_run",
                None,
                None,
                Some(&format!("port:{port}")),
                Some(1000),
            )
            .unwrap_err();
        assert!(
            err.contains("already has an active listener"),
            "unexpected error: {err}"
        );
        drop(listener);

        // Exited process must NOT false-positive match even if a listener appears right after exit,
        // and must return exited promptly without 120ms/iter loopback SYN stalls.
        let t0 = Instant::now();
        let out = mgr
            .start_with_root_opts(
                "cmd /c exit 7",
                None,
                None,
                Some(&format!("port:{port}")),
                Some(2000),
            )
            .unwrap();
        assert!(out.contains("exited 7"), "expected exited 7, got: {out}");
        assert!(
            t0.elapsed() < Duration::from_millis(900),
            "port wait on exited process took too long: {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn max_sessions_enforced_auto_reaps_exited_and_list_works() {
        let mgr = SessionManager::with_max_sessions(2);
        assert!(mgr.list().unwrap().contains("0 sessions"));

        let s1 = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap();
        let id1 = s1.split_whitespace().nth(1).unwrap().to_string();
        let s2 = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap();
        let id2 = s2.split_whitespace().nth(1).unwrap().to_string();

        let listed = mgr.list().unwrap();
        assert!(listed.contains(&id1) && listed.contains(&id2) && listed.contains("running"));
        assert!(listed.contains("2 sessions"));

        // 3rd live session must fail with MAX_SESSIONS limit.
        let err = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap_err();
        assert!(err.contains("maximum active sessions"), "got: {err}");

        mgr.kill(&id1).unwrap();
        mgr.kill(&id2).unwrap();

        // Start 2 short-lived sessions that exit quickly, then start a 3rd: auto-reap must free slots!
        let _ = mgr
            .start_with_root_opts("cmd /c exit 0", None, None, None, Some(200))
            .unwrap();
        let _ = mgr
            .start_with_root_opts("cmd /c exit 0", None, None, None, Some(200))
            .unwrap();
        // Wait briefly for watch_threads to record exit.
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            if mgr.list().map(|l| l.contains("exited 0")).unwrap_or(false) {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let s5 = mgr
            .start_with_root_opts("cmd /c exit 0", None, None, None, Some(200))
            .unwrap();
        assert!(s5.contains("started"));
    }

    #[test]
    fn session_manager_drop_handles_poisoned_mutex_without_panic() {
        let mgr = Arc::new(SessionManager::new());
        let _ = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap();
        let mgr_poison = mgr.clone();
        let _ = thread::spawn(move || {
            let _guard = mgr_poison.sessions.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        assert!(mgr.sessions.is_poisoned());
        // Dropping mgr must terminate child job via lock_unpoisoned without panicking.
        drop(mgr);
    }

    #[test]
    fn session_streams_stdout_and_stderr_and_records_fast_exit_via_managed_child() {
        let mgr = SessionManager::new();
        let mut combined = mgr
            .start_with_root_opts(
                "cmd /c \"echo SESS_OUT & echo SESS_ERR 1>&2 & exit 3\"",
                None,
                None,
                None,
                Some(1500),
            )
            .unwrap();
        let id = combined.split_whitespace().nth(1).unwrap().to_string();
        let dl = Instant::now() + Duration::from_secs(3);
        while !combined.contains("exited 3") && Instant::now() < dl {
            let chunk = mgr.read_opts(&id, Some(500), None, None).unwrap();
            combined.push('\n');
            combined.push_str(&chunk);
        }
        assert!(combined.contains("SESS_OUT"), "missing stdout: {combined:?}");
        assert!(combined.contains("SESS_ERR"), "missing stderr: {combined:?}");
        assert!(combined.contains("exited 3"), "expected exited 3: {combined:?}");
        let listed = mgr.list().unwrap();
        assert!(listed.contains("exited 3"), "list missing exited 3: {listed:?}");
    }

    #[test]
    fn session_interactive_write_and_read_roundtrip() {
        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts("cmd /q", None, None, None, Some(150))
            .unwrap();
        let id = started.split_whitespace().nth(1).unwrap().to_string();

        let echoed = mgr
            .write_opts(
                &id,
                "echo PING_ROUNDTRIP\r\n",
                Some(2000),
                Some("PING_ROUNDTRIP"),
                Some(2000),
            )
            .unwrap();
        assert!(echoed.contains("PING_ROUNDTRIP"), "got: {echoed:?}");
        assert!(!echoed.contains("wait_for timed out"), "got: {echoed:?}");

        let killed = mgr.kill(&id).unwrap();
        assert!(killed.contains("killed"), "got: {killed:?}");
    }

    #[test]
    fn wait_for_timeout_footer_reminds_caller_session_still_running_on_start_read_write() {
        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts(
                "cmd /c ping -n 5 127.0.0.1 >nul",
                None,
                None,
                Some("NEVER_MATCHES"),
                Some(80),
            )
            .unwrap();
        let id = started.split_whitespace().nth(1).unwrap().to_string();
        assert!(started.contains("wait_for timed out"), "got: {started:?}");
        assert!(started.contains("session still running"), "got: {started:?}");
        assert!(
            started.contains(&format!("session(action=\"kill\", id=\"{id}\")")),
            "got: {started:?}"
        );

        let read_out = mgr
            .read_opts(&id, None, Some("NEVER_MATCHES"), Some(80))
            .unwrap();
        assert!(read_out.contains("wait_for timed out"), "got: {read_out:?}");
        assert!(read_out.contains("session still running"), "got: {read_out:?}");
        assert!(
            read_out.contains(&format!("session(action=\"kill\", id=\"{id}\")")),
            "got: {read_out:?}"
        );
        mgr.kill(&id).unwrap();

        let repl = mgr
            .start_with_root_opts("cmd /q", None, None, None, Some(150))
            .unwrap();
        let repl_id = repl.split_whitespace().nth(1).unwrap().to_string();
        let write_out = mgr
            .write_opts(
                &repl_id,
                "rem quiet\r\n",
                None,
                Some("NEVER_MATCHES"),
                Some(80),
            )
            .unwrap();
        assert!(write_out.contains("wait_for timed out"), "got: {write_out:?}");
        assert!(write_out.contains("session still running"), "got: {write_out:?}");
        assert!(
            write_out.contains(&format!("session(action=\"kill\", id=\"{repl_id}\")")),
            "got: {write_out:?}"
        );
        mgr.kill(&repl_id).unwrap();

        // Exited process must report `exited <code>`, never `session still running`.
        let exited = mgr
            .start_with_root_opts("cmd /c exit 2", None, None, Some("NEVER_MATCHES"), Some(5000))
            .unwrap();
        assert!(exited.contains("exited 2"), "got: {exited:?}");
        assert!(!exited.contains("session still running"), "got: {exited:?}");
    }

    #[test]
    fn session_routes_env_vars_and_question_bracket_args_without_raw_cmd() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_session_route_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let npm_shim = base.join("npm.cmd");
        std::fs::write(&npm_shim, "@echo off\r\necho PORT=%PORT% ARGS=%*\r\n").unwrap();

        let mut env = runner_win::cached_process_env();
        let orig_path = env
            .iter()
            .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .unwrap_or_default();
        let new_path = format!("{};{orig_path}", base.display());
        set_env_case_insensitive(&mut env, "PATH", &new_path);
        set_env_case_insensitive(&mut env, "port", "9999");

        match resolve_session_command("PORT=3000 npm run dev", &base, &env).unwrap() {
            SessionLaunch::Direct(prog, args, launch_env) => {
                assert!(
                    prog.file_name()
                        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("npm.cmd")),
                    "unexpected prog: {}",
                    prog.display()
                );
                assert_eq!(
                    args,
                    vec![OsString::from("run"), OsString::from("dev")]
                );
                assert_eq!(
                    get_env_case_insensitive(&launch_env, "PORT").as_deref(),
                    Some("3000")
                );
            }
            SessionLaunch::CmdRaw(raw) => {
                panic!("PORT=3000 npm run dev must NOT fall back to CmdRaw: {raw}");
            }
        }

        match resolve_session_command("env PORT=4567 HOST=127.0.0.1 npm run dev", &base, &env)
            .unwrap()
        {
            SessionLaunch::Direct(prog, args, launch_env) => {
                assert!(prog.ends_with("npm.cmd"));
                assert_eq!(
                    args,
                    vec![OsString::from("run"), OsString::from("dev")]
                );
                assert_eq!(
                    get_env_case_insensitive(&launch_env, "PORT").as_deref(),
                    Some("4567")
                );
                assert_eq!(
                    get_env_case_insensitive(&launch_env, "HOST").as_deref(),
                    Some("127.0.0.1")
                );
            }
            SessionLaunch::CmdRaw(raw) => {
                panic!("env prefix must route via Direct: {raw}");
            }
        }

        match resolve_session_command(
            "cmd /c echo http://127.0.0.1:3000/q?a=1 item[0]",
            &base,
            &env,
        )
        .unwrap()
        {
            SessionLaunch::Direct(_, args, _) => {
                assert_eq!(
                    args,
                    vec![
                        OsString::from("/c"),
                        OsString::from("echo"),
                        OsString::from("http://127.0.0.1:3000/q?a=1"),
                        OsString::from("item[0]"),
                    ]
                );
            }
            SessionLaunch::CmdRaw(raw) => {
                panic!("?/[ args must NOT fall back to CmdRaw: {raw}");
            }
        }

        assert!(
            resolve_session_command("PORT=3000", &base, &env).is_err(),
            "bare env assignment without command must error"
        );

        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts(
                "PORT=3456 cmd /c \"echo PORT=%PORT% & ping -n 2 127.0.0.1 >nul\"",
                None,
                None,
                Some("PORT=3456"),
                Some(3000),
            )
            .unwrap();
        assert!(started.contains("PORT=3456"), "got: {started:?}");
        let id = started.split_whitespace().nth(1).unwrap().to_string();
        let _ = mgr.kill(&id);

        let qb = mgr
            .start_with_root_opts(
                "cmd /c echo query?x=1 arr[0]",
                None,
                None,
                Some(r"query\?x=1 arr\[0\]"),
                Some(3000),
            )
            .unwrap();
        assert!(qb.contains("query?x=1 arr[0]"), "got: {qb:?}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ring_buffer_overflow_never_splits_multibyte_utf8_chars() {
        let mut st = SessionOutputState {
            buf: VecDeque::new(),
            base_offset: 0,
            exited: false,
            exit_code: None,
            stdout_eof: false,
            stderr_eof: false,
            generation: 0,
        };

        // Mix 2-byte (`é`), 3-byte (`漢`), 4-byte (`🚀`), and ASCII across tiny ring cap.
        let chunks = ["aé漢", "🚀bc", "漢字é", "🚀xy"];
        for chunk in chunks {
            st.push_bytes_with_cap(chunk.as_bytes(), 10);
            let snap = st.snapshot_string();
            assert!(
                !snap.contains('\u{FFFD}'),
                "ring overflow split UTF-8 char: {snap:?}"
            );
            let raw: Vec<u8> = st.buf.iter().copied().collect();
            assert!(
                std::str::from_utf8(&raw).is_ok(),
                "ring buffer is not valid UTF-8: {raw:?}"
            );
        }

        // Single push larger than ring cap.
        let big = "漢🚀é".repeat(10);
        st.push_bytes_with_cap(big.as_bytes(), 16);
        let drained = st.drain_string();
        assert!(
            !drained.contains('\u{FFFD}'),
            "oversized push split UTF-8 char: {drained:?}"
        );
        assert!(st.buf.is_empty());

        // Split multi-byte char across two non-overflowing pushes stays intact.
        let han = "漢".as_bytes();
        st.push_bytes_with_cap(&han[..2], 64);
        st.push_bytes_with_cap(&han[2..], 64);
        assert_eq!(st.drain_string(), "漢");
    }

    #[test]
    fn incremental_regex_scan_cursor_handles_large_chunks_splits_ansi_and_anchors() {
        let mut st = SessionOutputState {
            buf: VecDeque::new(),
            base_offset: 0,
            exited: false,
            exit_code: None,
            stdout_eof: false,
            stderr_eof: false,
            generation: 0,
        };

        // 1. Push 256 KB of noise in 1 KB chunks; incremental window stays bounded O(1) per chunk.
        let line = format!("{}\n", "noisy_log_line_0123456789abcdef".repeat(32));
        let mut cursor = 0u64;
        for _ in 0..256 {
            st.push_bytes(line.as_bytes());
            let (win, prev_byte, end, _) = st.snapshot_window_from(cursor);
            assert_eq!(prev_byte, b'\n');
            assert!(
                win.len() <= REGEX_SCAN_OVERLAP_BYTES + line.len() + 256,
                "window unexpectedly grew to {} bytes (O(N^2) regression)",
                win.len()
            );
            cursor = end;
        }
        st.push_bytes(b"READY_TOKEN\n");
        let (win, prev_byte, _, _) = st.snapshot_window_from(cursor);
        assert_eq!(prev_byte, b'\n');
        assert!(win.contains("READY_TOKEN"));

        // 2. Live wait_for_session_condition with split token, split ANSI, and ^-anchor.
        let shared = Arc::new((
            Mutex::new(SessionOutputState {
                buf: VecDeque::new(),
                base_offset: 0,
                exited: false,
                exit_code: None,
                stdout_eof: false,
                stderr_eof: false,
                generation: 0,
            }),
            Condvar::new(),
        ));
        let sh_bg = shared.clone();
        let writer = thread::spawn(move || {
            let push = |bytes: &[u8]| {
                let (lock, cvar) = &*sh_bg;
                let mut g = lock_unpoisoned(lock);
                g.push_bytes(bytes);
                cvar.notify_all();
            };
            // Long >4 KB line containing "ANCHORED" mid-line must NOT match `^ANCHORED$`.
            let long_prefix = "x".repeat(5000);
            push(long_prefix.as_bytes());
            thread::sleep(Duration::from_millis(15));
            push(b"ANCHORED\n");
            thread::sleep(Duration::from_millis(15));
            // Split ANSI + token across chunks on its own line.
            push(b"\x1b[32");
            thread::sleep(Duration::from_millis(15));
            push(b"mANC");
            thread::sleep(Duration::from_millis(15));
            push(b"HORED\x1b[0m\n");
        });

        let spec = parse_wait_for("^ANCHORED$").unwrap();
        let (out, _, _, matched) = wait_for_session_condition(&shared, &spec, 2000, None, None);
        writer.join().unwrap();
        assert!(matched, "expected ^ANCHORED$ to match on its own line");
        assert!(out.contains("x".repeat(100).as_str()));
    }

    #[tokio::test]
    async fn doctor_is_isolated_from_cwd_and_excludes_domain_tools() {
        let report = run_doctor().await;
        assert!(report.contains("fastsh doctor"), "got: {report}");
        assert!(
            report.contains("piped `| rg` self-test:") && report.contains("PASS"),
            "missing piped | rg PASS marker: {report}"
        );
        assert!(
            !report.to_ascii_lowercase().contains("rojo"),
            "domain-specific tool should be removed from doctor: {report}"
        );
        let leftover: Vec<_> = std::fs::read_dir(std::env::temp_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("fastsh_doctor_{}_", std::process::id()))
            })
            .collect();
        assert!(
            leftover.is_empty(),
            "doctor left behind temp fixture(s): {leftover:?}"
        );
    }

    #[test]
    fn wait_for_respects_start_cursor_and_cancel_and_rejects_env_with_redirect() {
        let shared = Arc::new((
            Mutex::new(SessionOutputState {
                buf: VecDeque::new(),
                base_offset: 0,
                exited: false,
                exit_code: None,
                stdout_eof: false,
                stderr_eof: false,
                generation: 0,
            }),
            Condvar::new(),
        ));
        {
            let mut st = lock_unpoisoned(&shared.0);
            st.push_bytes(b"READY\n");
        }
        let cursor_after_old = lock_unpoisoned(&shared.0).end_offset();

        // Pre-existing "READY" before start_cursor must NOT match, and cancel unblocks promptly.
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = cancel.clone();
        let bg = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            cancel_bg.store(true, Ordering::Relaxed);
        });
        let spec = parse_wait_for("READY").unwrap();
        let t0 = Instant::now();
        let (_, _, _, matched) =
            wait_for_session_condition(&shared, &spec, 5000, Some(cursor_after_old), Some(&cancel));
        bg.join().unwrap();
        assert!(!matched, "stale pre-cursor READY must not match");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "cancellation should exit wait_for well before 5s cap"
        );

        // Inline KEY=VAL + shell redirect returns a clear error instead of silent cmd.exe failure.
        let env = runner_win::cached_process_env();
        let err = match resolve_session_command("FOO=1 echo hi > out.txt", &std::env::temp_dir(), &env)
        {
            Err(e) => e,
            Ok(_) => panic!("KEY=VAL with redirect must error cleanly"),
        };
        assert!(err.contains("KEY=VAL"), "got: {err}");
    }
}
