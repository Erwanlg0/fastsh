use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::handover::{self, HostDeadline};
use crate::output;

use super::exec::run_command_with_root_env_and_files_cancel;
use super::fence::canonicalize_clean;
use super::{BatchJob, BatchOutput, CancelHandle, RunOutput};

/// Runs N independent commands in parallel across CPU threads.
pub async fn run_batch(jobs: Vec<BatchJob>, max_concurrency: Option<usize>) -> BatchOutput {
    run_batch_with_root(jobs, max_concurrency, None).await
}

/// Runs N commands in parallel, optionally fenced inside canonical `root`.
pub async fn run_batch_with_root(
    jobs: Vec<BatchJob>,
    max_concurrency: Option<usize>,
    root: Option<&Path>,
) -> BatchOutput {
    run_batch_with_opts(jobs, max_concurrency, root, false).await
}

/// Error text for a job fail_fast skipped before it started.
const FAIL_FAST_SKIP: &str = "skipped: fail_fast aborted batch";

/// Most bytes of a job's stdout exported to a direct dependent as `$OUT_<id>`.
/// `$FILE_<id>` always keeps the full text.
const BATCH_OUT_ENV_CAP: usize = 16_384;

/// The `$OUT_<id>` value derived from one job's stdout.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OutEnvValue {
    /// Exported text: trailing `\r`/`\n` stripped (trailing spaces kept), cut
    /// at the first NUL and at `BATCH_OUT_ENV_CAP`. Never carries a marker, so
    /// JSON or pipeline consumers see only real output bytes.
    value: String,
    /// The value is shorter than the stripped output (cap or NUL cut); exported
    /// to dependents as `OUT_<id>_TRUNCATED=1`.
    truncated: bool,
    /// The output held a NUL byte, which a Windows environment block cannot carry.
    had_nul: bool,
    /// Byte length of the stripped output before any cut.
    full_len: usize,
}

fn out_env_value(stdout: &str) -> OutEnvValue {
    let stripped = stdout.trim_end_matches(['\r', '\n']);
    let (body, had_nul) = match stripped.find('\0') {
        Some(nul) => (&stripped[..nul], true),
        None => (stripped, false),
    };
    let cut = output::floor_char_boundary(body, BATCH_OUT_ENV_CAP);
    OutEnvValue {
        value: body[..cut].to_string(),
        truncated: had_nul || cut < body.len(),
        had_nul,
        full_len: stripped.len(),
    }
}

/// Footer note for a dependent whose command reads a cut `$OUT_<id>`.
fn out_env_diagnostic(id: &str, out: &OutEnvValue) -> Option<String> {
    if out.had_nul {
        Some(format!(
            "$OUT_{id} cut at a NUL byte (Windows env vars cannot hold NUL; OUT_{id}_TRUNCATED=1): read $FILE_{id} for the full output"
        ))
    } else if out.truncated {
        Some(format!(
            "$OUT_{id} truncated to {} of {} B (OUT_{id}_TRUNCATED=1): read $FILE_{id} for the full output",
            out.value.len(),
            out.full_len
        ))
    } else {
        None
    }
}

#[derive(Clone)]
struct JobDone {
    ok: bool,
    out: OutEnvValue,
    file_val: Option<PathBuf>,
    /// The job is still running as a session, so there is no result to build on.
    handed_over: bool,
}

enum DepResolution {
    Pending,
    Skip(String),
    Ready {
        dep_env: HashMap<OsString, OsString>,
        dep_allowed_files: Vec<PathBuf>,
        diagnostics: Vec<String>,
    },
}

fn resolve_ready_deps(
    job: &BatchJob,
    id_map: &HashMap<String, usize>,
    done_states: &[Option<JobDone>],
) -> DepResolution {
    let mut all_ready = true;
    for dep_id in &job.after {
        let d_idx = id_map[dep_id];
        match &done_states[d_idx] {
            None => all_ready = false,
            Some(st) if st.handed_over => {
                return DepResolution::Skip(crate::HOST_NOT_STARTED.to_string());
            }
            Some(st) if !st.ok => {
                return DepResolution::Skip(format!("skipped: dependency '{dep_id}' failed"));
            }
            Some(_) => {}
        }
    }
    for dep_id in &job.after_any {
        let d_idx = id_map[dep_id];
        if done_states[d_idx].is_none() {
            all_ready = false;
        }
    }
    if !all_ready {
        return DepResolution::Pending;
    }

    // Only direct `after`/`after_any` dependencies are exported, so a job never
    // sees a sibling's output it did not declare.
    let mut dep_env: HashMap<OsString, OsString> = HashMap::new();
    let mut dep_allowed_files: Vec<PathBuf> = Vec::new();
    let mut diagnostics: Vec<String> = Vec::new();
    let mut seen_files: HashSet<PathBuf> = HashSet::new();
    let cmd_upper = job.cmd.to_ascii_uppercase();
    for dep_id in job.after.iter().chain(job.after_any.iter()) {
        let d_idx = id_map[dep_id];
        if let Some(st) = &done_states[d_idx] {
            dep_env.insert(
                OsString::from(format!("OUT_{dep_id}")),
                OsString::from(&st.out.value),
            );
            if st.out.truncated {
                dep_env.insert(
                    OsString::from(format!("OUT_{dep_id}_TRUNCATED")),
                    OsString::from("1"),
                );
                // Windows env names are case-insensitive (`$out_a` -> `OUT_A`).
                let referenced =
                    cmd_upper.contains(&format!("OUT_{}", dep_id.to_ascii_uppercase()));
                if referenced {
                    if let Some(note) = out_env_diagnostic(dep_id, &st.out) {
                        if !diagnostics.contains(&note) {
                            diagnostics.push(note);
                        }
                    }
                }
            }
            if let Some(ref fp) = st.file_val {
                dep_env.insert(
                    OsString::from(format!("FILE_{dep_id}")),
                    fp.as_os_str().to_os_string(),
                );
                if seen_files.insert(fp.clone()) {
                    dep_allowed_files.push(fp.clone());
                }
            }
        }
    }
    DepResolution::Ready {
        dep_env,
        dep_allowed_files,
        diagnostics,
    }
}

struct BatchTempCleaner(Arc<parking_lot::Mutex<Vec<PathBuf>>>);

impl Drop for BatchTempCleaner {
    fn drop(&mut self) {
        let paths = std::mem::take(&mut *self.0.lock());
        for p in paths {
            let _ = fs::remove_file(p);
        }
    }
}

fn validate_batch_dag(jobs: &[BatchJob]) -> Result<(), String> {
    let mut id_to_idx: HashMap<&str, usize> = HashMap::new();
    let mut id_lower: HashSet<String> = HashSet::new();
    for (i, job) in jobs.iter().enumerate() {
        if let Some(ref id) = job.id {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(format!("invalid job id '{id}' (must match [A-Za-z0-9_]+)"));
            }
            if !id_lower.insert(id.to_ascii_lowercase()) {
                return Err(format!(
                    "duplicate job id '{id}' (case-insensitive collision on Windows)"
                ));
            }
            id_to_idx.insert(id.as_str(), i);
        }
    }
    for job in jobs {
        for dep in job.after.iter().chain(job.after_any.iter()) {
            if !id_to_idx.contains_key(dep.as_str()) {
                return Err(format!("unknown dependency id '{dep}'"));
            }
        }
    }
    // Kahn's topological check for cycles
    let n = jobs.len();
    let mut indeg = vec![0usize; n];
    let mut rev: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, job) in jobs.iter().enumerate() {
        let mut seen = HashSet::new();
        for dep in job.after.iter().chain(job.after_any.iter()) {
            let d = id_to_idx[dep.as_str()];
            if seen.insert(d) {
                indeg[i] += 1;
                rev[d].push(i);
            }
        }
    }
    let mut q: VecDeque<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
    let mut visited = 0usize;
    while let Some(u) = q.pop_front() {
        visited += 1;
        for &v in &rev[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                q.push_back(v);
            }
        }
    }
    if visited != n {
        return Err("dependency cycle detected in run_batch `after` graph".into());
    }
    Ok(())
}

/// Runs N commands in parallel or topological DAG order, with optional fail-fast cancellation.
pub async fn run_batch_with_opts(
    jobs: Vec<BatchJob>,
    max_concurrency: Option<usize>,
    root: Option<&Path>,
    fail_fast: bool,
) -> BatchOutput {
    run_batch_with_opts_cancel(jobs, max_concurrency, root, fail_fast, None, None).await
}

/// The result of a job whose turn came after `cutoff`: it is not started.
fn refuse_after(cutoff: Option<Instant>, requested_ms: Option<u64>) -> Option<String> {
    // A requested timeout of 0 already means "do not launch" and keeps its own result.
    let past = cutoff.is_some_and(|at| Instant::now() >= at) && requested_ms != Some(0);
    past.then(|| crate::HOST_NOT_STARTED.to_string())
}

/// Runs one job, which outlives the batch when the host's deadline comes first.
async fn run_one(
    job: BatchJob,
    root: Option<&Path>,
    env: HashMap<OsString, OsString>,
    allowed_read_files: Vec<PathBuf>,
    keep: Option<Arc<BatchTempCleaner>>,
    cancel: Option<CancelHandle>,
    host: Option<&HostDeadline>,
) -> anyhow::Result<RunOutput> {
    let Some(host) = host else {
        return run_command_with_root_env_and_files_cancel(
            &job.cmd,
            job.cwd.as_deref(),
            job.timeout_ms,
            root,
            Some(&env).filter(|env| !env.is_empty()),
            allowed_read_files,
            cancel,
        )
        .await;
    };
    let job = handover::Job {
        cmd: job.cmd,
        cwd: job.cwd,
        timeout_ms: job.timeout_ms,
        root: root.map(Path::to_path_buf),
        env,
        allowed_read_files,
        keep: keep.map(|k| k as _),
    };
    handover::run(job, cancel.as_ref(), host).await
}

/// Runs N commands in parallel or topological DAG order with cooperative cancellation.
/// At the host's deadline running jobs go on as sessions, no further job starts, and all results
/// so far are kept.
pub async fn run_batch_with_opts_cancel(
    jobs: Vec<BatchJob>,
    max_concurrency: Option<usize>,
    root: Option<&Path>,
    fail_fast: bool,
    cancel: Option<CancelHandle>,
    host: Option<HostDeadline>,
) -> BatchOutput {
    let start = Instant::now();
    let cutoff = host.as_ref().map(|h| h.at);
    let host = host.as_ref();
    let default_conc = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .min(32);
    let conc = max_concurrency.unwrap_or(default_conc).clamp(1, 32);

    let has_dag = jobs
        .iter()
        .any(|j| !j.after.is_empty() || !j.after_any.is_empty() || j.id.is_some());

    if !has_dag && !fail_fast {
        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let futs = jobs.into_iter().map(|job| {
            let sem = sem.clone();
            let cancel = cancel.clone();
            async move {
                if cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                    return Err("cancelled".to_string());
                }
                let _permit = sem
                    .acquire()
                    .await
                    .map_err(|e| format!("semaphore error: {e}"))?;
                if cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                    return Err("cancelled".to_string());
                }
                if let Some(reason) = refuse_after(cutoff, job.timeout_ms) {
                    return Err(reason);
                }
                run_one(job, root, HashMap::new(), Vec::new(), None, cancel, host)
                    .await
                    .map_err(|e| e.to_string())
            }
        });
        let results = futures::future::join_all(futs).await;
        return BatchOutput {
            results,
            total_elapsed_ms: start.elapsed().as_millis(),
        };
    }

    if let Err(err) = validate_batch_dag(&jobs) {
        let results = jobs.iter().map(|_| Err(err.clone())).collect();
        return BatchOutput {
            results,
            total_elapsed_ms: start.elapsed().as_millis(),
        };
    }

    let n = jobs.len();
    let sem = Arc::new(tokio::sync::Semaphore::new(conc));
    let notify = Arc::new(tokio::sync::Notify::new());
    // Sibling-failure signal for fail_fast. It only stops jobs that have not
    // started; running jobs keep the caller's `cancel` (client cancel / overall
    // timeout), so a sibling failure never kills them mid-run (#163).
    let fail_fast_tripped = Arc::new(AtomicBool::new(false));
    let id_map: Arc<HashMap<String, usize>> = Arc::new(
        jobs.iter()
            .enumerate()
            .filter_map(|(i, j)| j.id.as_ref().map(|id| (id.clone(), i)))
            .collect(),
    );
    // Match `OUT_<dep>` / `FILE_<dep>` case-insensitively because Windows env
    // vars & shell var names are case-insensitive (`exec.rs` uppercases
    // `$file_a` -> `FILE_A`). A dependent that reads `$OUT_<dep>` also gets
    // the spill file, so a truncated `$OUT_` can point at the full text.
    let file_referenced_ids: Arc<HashSet<usize>> = Arc::new(
        jobs.iter()
            .flat_map(|j| {
                let cmd_upper = j.cmd.to_ascii_uppercase();
                j.after
                    .iter()
                    .chain(j.after_any.iter())
                    .filter(move |dep| {
                        let dep_upper = dep.to_ascii_uppercase();
                        cmd_upper.contains(&format!("FILE_{dep_upper}"))
                            || cmd_upper.contains(&format!("OUT_{dep_upper}"))
                    })
                    .filter_map(|dep| id_map.get(dep).copied())
            })
            .collect(),
    );
    let temp_files = Arc::new(parking_lot::Mutex::new(Vec::<PathBuf>::new()));
    // A job that goes on as a session keeps the files it reads until it ends.
    let temp_cleaner = Arc::new(BatchTempCleaner(temp_files.clone()));
    let done_states: Arc<parking_lot::Mutex<Vec<Option<JobDone>>>> =
        Arc::new(parking_lot::Mutex::new(vec![None; n]));

    let futs = jobs.into_iter().map(|job| {
        let sem = sem.clone();
        let notify = notify.clone();
        let fail_fast_tripped = fail_fast_tripped.clone();
        let cancel = cancel.clone();
        let id_map = id_map.clone();
        let file_referenced_ids = file_referenced_ids.clone();
        let temp_files = temp_files.clone();
        let temp_cleaner = temp_cleaner.clone();
        let done_states = done_states.clone();
        let my_idx = job.id.as_ref().and_then(|id| id_map.get(id).copied());

        async move {
            let mut dep_env: HashMap<OsString, OsString> = HashMap::new();
            let mut dep_allowed_files: Vec<PathBuf> = Vec::new();
            let mut diagnostics: Vec<String> = Vec::new();
            let mut skip_reason: Option<String> = None;
            // `after_any` jobs (cleanup/reporting steps) are exempt from
            // fail_fast; their ordinary `after` edges still apply through
            // `resolve_ready_deps`.
            let ff_skips_me = fail_fast && job.after_any.is_empty();
            let client_cancelled = || cancel.as_ref().is_some_and(CancelHandle::is_cancelled);
            let ff_tripped = || ff_skips_me && fail_fast_tripped.load(Ordering::Acquire);

            if !job.after.is_empty() || !job.after_any.is_empty() {
                loop {
                    let mut notified = std::pin::pin!(notify.notified());
                    notified.as_mut().enable();
                    let resolution = {
                        let guard = done_states.lock();
                        resolve_ready_deps(&job, &id_map, &guard)
                    };
                    match resolution {
                        DepResolution::Ready {
                            dep_env: ready_env,
                            dep_allowed_files: ready_files,
                            diagnostics: ready_notes,
                        } => {
                            dep_env = ready_env;
                            dep_allowed_files = ready_files;
                            diagnostics = ready_notes;
                            break;
                        }
                        DepResolution::Skip(reason) => {
                            skip_reason = Some(reason);
                            break;
                        }
                        DepResolution::Pending => {}
                    }
                    if client_cancelled() {
                        skip_reason = Some("cancelled".to_string());
                        break;
                    }
                    if ff_tripped() {
                        skip_reason = Some(FAIL_FAST_SKIP.to_string());
                        break;
                    }
                    // A failing sibling calls `notify_waiters` after publishing
                    // `fail_fast_tripped`, so waiting on `notified` suffices.
                    if let Some(ref c) = cancel {
                        tokio::select! {
                            _ = notified => {}
                            _ = c.cancelled() => {
                                skip_reason = Some("cancelled".to_string());
                                break;
                            }
                        }
                    } else {
                        notified.await;
                    }
                }
            }

            // Held until fail_fast state is published below, so a queued job
            // cannot take this permit and slip past the `fail_fast_tripped`
            // check before it is set.
            let mut permit: Option<tokio::sync::SemaphorePermit<'_>> = None;
            let mut res: Result<RunOutput, String> = if let Some(reason) = skip_reason {
                Err(reason)
            } else if client_cancelled() {
                Err("cancelled".to_string())
            } else if ff_tripped() {
                Err(FAIL_FAST_SKIP.to_string())
            } else {
                match sem.acquire().await {
                    Err(e) => Err(format!("semaphore error: {e}")),
                    Ok(p) => {
                        permit = Some(p);
                        if client_cancelled() {
                            Err("cancelled".to_string())
                        } else if ff_tripped() {
                            Err(FAIL_FAST_SKIP.to_string())
                        } else if let Some(reason) = refuse_after(cutoff, job.timeout_ms) {
                            Err(reason)
                        } else {
                            run_one(
                                job,
                                root,
                                dep_env,
                                dep_allowed_files,
                                Some(temp_cleaner),
                                cancel.clone(),
                                host,
                            )
                            .await
                            .map_err(|e| e.to_string())
                        }
                    }
                }
            };

            let ok = res
                .as_ref()
                .map(|r| r.exit_code == 0 && !r.timed_out)
                .unwrap_or(false);
            let handed_over = res.as_ref().is_ok_and(|r| handover::session_of(r).is_some());
            if fail_fast && !ok {
                fail_fast_tripped.store(true, Ordering::Release);
            }
            drop(permit);

            if let Ok(r) = res.as_mut() {
                if !diagnostics.is_empty() {
                    let notes = diagnostics.join(" · ");
                    r.hint = Some(match r.hint.take() {
                        Some(h) if !h.is_empty() => format!("{h} · {notes}"),
                        _ => notes,
                    });
                }
            }

            if let Some(idx) = my_idx {
                let (out, file_val) = match &res {
                    Ok(r) => {
                        let file_opt = if file_referenced_ids.contains(&idx) {
                            let payload = r.stdout.clone();
                            tokio::task::spawn_blocking(move || {
                                crate::output::save_overflow_file(&payload)
                                    .ok()
                                    .map(|p| canonicalize_clean(&p).unwrap_or(p))
                            })
                            .await
                            .ok()
                            .flatten()
                            .inspect(|canon| {
                                temp_files.lock().push(canon.clone());
                            })
                        } else {
                            None
                        };
                        (out_env_value(&r.stdout), file_opt)
                    }
                    Err(_) => (out_env_value(""), None),
                };
                done_states.lock()[idx] = Some(JobDone {
                    ok,
                    out,
                    file_val,
                    handed_over,
                });
                notify.notify_waiters();
            } else if fail_fast && !ok {
                notify.notify_waiters();
            }

            res
        }
    });

    let results = futures::future::join_all(futs).await;
    BatchOutput {
        results,
        total_elapsed_ms: start.elapsed().as_millis(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: Option<&str>, cmd: &str, after: &[&str], after_any: &[&str]) -> BatchJob {
        BatchJob {
            id: id.map(str::to_string),
            cmd: cmd.into(),
            cwd: None,
            timeout_ms: Some(30_000),
            after: after.iter().map(|s| (*s).to_string()).collect(),
            after_any: after_any.iter().map(|s| (*s).to_string()).collect(),
            reserve_output_bytes: None,
        }
    }

    fn ok_stdout(out: &BatchOutput, i: usize) -> &RunOutput {
        out.results[i]
            .as_ref()
            .unwrap_or_else(|e| panic!("job {i} errored: {e}"))
    }

    #[test]
    fn out_value_strips_trailing_cr_lf_but_keeps_spaces() {
        assert_eq!(out_env_value("x   \n").value, "x   ");
        assert_eq!(out_env_value("x\t\t\r\n\r\n").value, "x\t\t");
        assert_eq!(out_env_value("x \n\r").value, "x ");
        assert_eq!(out_env_value("a\nb\n").value, "a\nb");
        let plain = out_env_value("hello\n");
        assert!(!plain.truncated && !plain.had_nul);
        assert_eq!(out_env_diagnostic("a", &plain), None);
    }

    #[test]
    fn out_value_over_cap_is_cut_without_marker() {
        let big = "é".repeat(BATCH_OUT_ENV_CAP); // 2 bytes each: cut lands mid-char
        let v = out_env_value(&format!("{big}\n"));
        assert!(v.truncated && !v.had_nul);
        assert!(v.value.len() <= BATCH_OUT_ENV_CAP);
        assert!(v.value.chars().all(|c| c == 'é'), "no marker inside value");
        assert_eq!(v.full_len, big.len());
        let note = out_env_diagnostic("big", &v).unwrap();
        assert!(note.contains("OUT_big_TRUNCATED=1") && note.contains("$FILE_big"));
    }

    #[test]
    fn out_value_with_nul_is_cut_and_points_at_file() {
        let v = out_env_value("ab\0cd\n");
        assert_eq!(v.value, "ab");
        assert!(v.truncated && v.had_nul);
        let note = out_env_diagnostic("bin", &v).unwrap();
        assert!(note.contains("NUL") && note.contains("$FILE_bin"), "{note}");
    }

    #[tokio::test]
    async fn out_env_preserves_trailing_spaces() {
        let out = run_batch_with_opts(
            vec![
                job(Some("a"), "echo 'x   '", &[], &[]),
                job(Some("b"), "echo \"[$OUT_a]\"", &["a"], &[]),
            ],
            Some(2),
            None,
            false,
        )
        .await;
        assert_eq!(ok_stdout(&out, 1).stdout.trim_end_matches('\n'), "[x   ]");
    }

    #[tokio::test]
    async fn out_env_is_scoped_to_direct_dependencies() {
        let out = run_batch_with_opts(
            vec![
                job(Some("a"), "echo alpha", &[], &[]),
                job(Some("b"), "echo beta", &["a"], &[]),
                job(Some("c"), "echo \"[$OUT_a][$OUT_b]\"", &["b"], &[]),
            ],
            Some(3),
            None,
            false,
        )
        .await;
        assert_eq!(
            ok_stdout(&out, 2).stdout.trim_end_matches('\n'),
            "[][beta]",
            "non-dependency output leaked"
        );
    }

    #[tokio::test]
    async fn out_env_over_cap_sets_truncated_flag_and_diagnostic() {
        let out = run_batch_with_opts(
            vec![
                job(
                    Some("big"),
                    "awk 'BEGIN { for (i = 0; i < 20000; i++) printf \"x\" }'",
                    &[],
                    &[],
                ),
                job(
                    Some("show"),
                    "echo \"$OUT_big_TRUNCATED\"; printf '%s' \"$OUT_big\" | wc -c",
                    &["big"],
                    &[],
                ),
                job(Some("size"), "cat \"$FILE_big\" | wc -c", &["big"], &[]),
                job(Some("small"), "echo tiny", &[], &[]),
                job(
                    Some("flag"),
                    "echo \"[$OUT_small_TRUNCATED]\"",
                    &["small"],
                    &[],
                ),
            ],
            Some(4),
            None,
            false,
        )
        .await;
        let shown = ok_stdout(&out, 1);
        let lines: Vec<&str> = shown.stdout.lines().map(str::trim).collect();
        assert_eq!(lines, ["1", "16384"], "stdout: {:?}", shown.stdout);
        let hint = shown.hint.as_deref().unwrap_or_default();
        assert!(
            hint.contains("$OUT_big truncated") && hint.contains("$FILE_big"),
            "missing truncation diagnostic: {hint:?}"
        );
        assert_eq!(ok_stdout(&out, 2).stdout.trim(), "20000");
        assert_eq!(ok_stdout(&out, 4).stdout.trim_end_matches('\n'), "[]");
    }

    #[tokio::test]
    async fn fail_fast_skips_queued_job_at_concurrency_one() {
        let out = run_batch_with_opts(
            vec![
                job(None, "false", &[], &[]),
                job(None, "echo SHOULD_NOT_RUN", &[], &[]),
            ],
            Some(1),
            None,
            true,
        )
        .await;
        assert_eq!(ok_stdout(&out, 0).exit_code, 1);
        assert_eq!(
            out.results[1].as_ref().err().map(String::as_str),
            Some(FAIL_FAST_SKIP),
            "queued job slipped past fail_fast: {:?}",
            out.results[1]
        );
    }

    #[tokio::test]
    async fn fail_fast_lets_running_jobs_finish() {
        let out = run_batch_with_opts(
            vec![
                job(None, "sleep 1; echo SLOW_DONE", &[], &[]),
                job(None, "false", &[], &[]),
                job(None, "echo queued", &[], &[]),
            ],
            Some(2),
            None,
            true,
        )
        .await;
        let slow = ok_stdout(&out, 0);
        assert_eq!(slow.exit_code, 0, "running job was killed: {slow:?}");
        assert!(slow.stdout.contains("SLOW_DONE"), "{slow:?}");
        assert_eq!(ok_stdout(&out, 1).exit_code, 1);
        assert_eq!(
            out.results[2].as_ref().err().map(String::as_str),
            Some(FAIL_FAST_SKIP)
        );
    }

    #[tokio::test]
    async fn fail_fast_after_any_runs_but_keeps_after_requirements() {
        let out = run_batch_with_opts(
            vec![
                job(Some("bad"), "false", &[], &[]),
                job(Some("cleanup"), "echo CLEANUP", &[], &["bad"]),
                job(Some("good"), "echo good", &[], &[]),
                job(Some("needs_bad"), "echo NO", &["bad"], &["good"]),
                job(Some("waiter"), "echo NO", &["good"], &[]),
            ],
            Some(1),
            None,
            true,
        )
        .await;
        assert!(ok_stdout(&out, 1).stdout.contains("CLEANUP"));
        let needs_bad = out.results[3].as_ref().unwrap_err();
        assert!(
            needs_bad.contains("dependency 'bad' failed"),
            "after edge ignored: {needs_bad}"
        );
        assert!(out.results[4].is_err(), "{:?}", out.results[4]);
    }
}
