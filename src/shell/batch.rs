use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::output;

use super::exec::{run_command_with_root_cancel, run_command_with_root_env_and_files_cancel};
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

#[derive(Clone)]
struct JobDone {
    ok: bool,
    out_val: String,
    file_val: Option<PathBuf>,
}

enum DepResolution {
    Pending,
    Skip(String),
    Ready {
        dep_env: HashMap<OsString, OsString>,
        dep_allowed_files: Vec<PathBuf>,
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

    let mut dep_env: HashMap<OsString, OsString> = HashMap::new();
    let mut dep_allowed_files: Vec<PathBuf> = Vec::new();
    let mut seen_files: HashSet<PathBuf> = HashSet::new();
    for dep_id in job.after.iter().chain(job.after_any.iter()) {
        let d_idx = id_map[dep_id];
        if let Some(st) = &done_states[d_idx] {
            dep_env.insert(
                OsString::from(format!("OUT_{dep_id}")),
                OsString::from(&st.out_val),
            );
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
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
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
                return Err(format!(
                    "invalid job id '{id}' (must match [A-Za-z0-9_]+)"
                ));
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
    run_batch_with_opts_cancel(jobs, max_concurrency, root, fail_fast, None).await
}

/// Runs N commands in parallel or topological DAG order with cooperative cancellation.
pub async fn run_batch_with_opts_cancel(
    jobs: Vec<BatchJob>,
    max_concurrency: Option<usize>,
    root: Option<&Path>,
    fail_fast: bool,
    cancel: Option<CancelHandle>,
) -> BatchOutput {
    let start = Instant::now();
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
                run_command_with_root_cancel(
                    &job.cmd,
                    job.cwd.as_deref(),
                    job.timeout_ms,
                    root,
                    cancel,
                )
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
    let aborted = Arc::new(AtomicBool::new(false));
    let batch_cancel = CancelHandle::new();
    let _parent_cancel_guard = if fail_fast {
        cancel.as_ref().map(|parent| {
            if parent.is_cancelled() {
                batch_cancel.cancel();
            }
            let parent = parent.clone();
            let child = batch_cancel.clone();
            AbortOnDrop(tokio::spawn(async move {
                parent.cancelled().await;
                child.cancel();
            }))
        })
    } else {
        None
    };
    let id_map: Arc<HashMap<String, usize>> = Arc::new(
        jobs.iter()
            .enumerate()
            .filter_map(|(i, j)| j.id.as_ref().map(|id| (id.clone(), i)))
            .collect(),
    );
    let file_referenced_ids: Arc<HashSet<usize>> = Arc::new(
        jobs.iter()
            .flat_map(|j| {
                let cmd = &j.cmd;
                j.after
                    .iter()
                    .chain(j.after_any.iter())
                    .filter(move |dep| cmd.contains(&format!("FILE_{dep}")))
                    .filter_map(|dep| id_map.get(dep).copied())
            })
            .collect(),
    );
    let temp_files = Arc::new(parking_lot::Mutex::new(Vec::<PathBuf>::new()));
    let _temp_cleaner = BatchTempCleaner(temp_files.clone());
    let done_states: Arc<parking_lot::Mutex<Vec<Option<JobDone>>>> =
        Arc::new(parking_lot::Mutex::new(vec![None; n]));

    let futs = jobs.into_iter().map(|job| {
        let sem = sem.clone();
        let notify = notify.clone();
        let aborted = aborted.clone();
        let batch_cancel = batch_cancel.clone();
        let cancel = cancel.clone();
        let id_map = id_map.clone();
        let file_referenced_ids = file_referenced_ids.clone();
        let temp_files = temp_files.clone();
        let done_states = done_states.clone();
        let my_idx = job.id.as_ref().and_then(|id| id_map.get(id).copied());

        async move {
            let mut dep_env: HashMap<OsString, OsString> = HashMap::new();
            let mut dep_allowed_files: Vec<PathBuf> = Vec::new();
            let mut skip_reason: Option<String> = None;
            let has_after_any = !job.after_any.is_empty();
            let job_cancel = if has_after_any {
                cancel.clone()
            } else if fail_fast {
                Some(batch_cancel.clone())
            } else {
                cancel.clone()
            };

            if !job.after.is_empty() || has_after_any {
                loop {
                    let mut notified = std::pin::pin!(notify.notified());
                    notified.as_mut().enable();
                    let resolution = {
                        let guard = done_states.lock();
                        resolve_ready_deps(&job, &id_map, &guard)
                    };
                    match resolution {
                        DepResolution::Ready {
                            dep_env: env,
                            dep_allowed_files: files,
                        } => {
                            dep_env = env;
                            dep_allowed_files = files;
                            break;
                        }
                        DepResolution::Skip(reason) => {
                            skip_reason = Some(reason);
                            break;
                        }
                        DepResolution::Pending => {}
                    }
                    if job_cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                        skip_reason = Some("cancelled".to_string());
                        break;
                    }
                    if fail_fast && !has_after_any && aborted.load(Ordering::Acquire) {
                        skip_reason = Some("skipped: fail_fast aborted batch".to_string());
                        break;
                    }
                    if let Some(ref c) = job_cancel {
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

            let res: Result<RunOutput, String> = if let Some(reason) = skip_reason {
                Err(reason)
            } else if job_cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                Err("cancelled".to_string())
            } else if fail_fast && !has_after_any && aborted.load(Ordering::Acquire) {
                Err("skipped: fail_fast aborted batch".to_string())
            } else {
                let _permit = sem
                    .acquire()
                    .await
                    .map_err(|e| format!("semaphore error: {e}"))?;
                if job_cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                    Err("cancelled".to_string())
                } else if fail_fast && !has_after_any && aborted.load(Ordering::Acquire) {
                    Err("skipped: fail_fast aborted batch".to_string())
                } else {
                    run_command_with_root_env_and_files_cancel(
                        &job.cmd,
                        job.cwd.as_deref(),
                        job.timeout_ms,
                        root,
                        if dep_env.is_empty() { None } else { Some(&dep_env) },
                        dep_allowed_files,
                        job_cancel.clone(),
                    )
                    .await
                    .map_err(|e| e.to_string())
                }
            };

            let ok = res
                .as_ref()
                .map(|r| r.exit_code == 0 && !r.timed_out)
                .unwrap_or(false);
            if fail_fast && !ok {
                aborted.store(true, Ordering::Release);
                batch_cancel.cancel();
                notify.notify_waiters();
            }

            if let Some(idx) = my_idx {
                let (out_val, file_val) = match &res {
                    Ok(r) => {
                        let trimmed = r.stdout.trim_end().to_string();
                        let file_opt = if file_referenced_ids.contains(&idx) {
                            let stdout_owned = r.stdout.clone();
                            tokio::task::spawn_blocking(move || {
                                crate::output::save_overflow_file(&stdout_owned)
                            })
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .map(|p| {
                                let canon = canonicalize_clean(&p).unwrap_or(p);
                                temp_files.lock().push(canon.clone());
                                canon
                            })
                        } else {
                            None
                        };
                        let env_val = if trimmed.len() > 16_384 {
                            trimmed[..output::floor_char_boundary(&trimmed, 16_384)].to_string()
                        } else {
                            trimmed
                        };
                        (env_val, file_opt)
                    }
                    Err(_) => (String::new(), None),
                };
                done_states.lock()[idx] = Some(JobDone {
                    ok,
                    out_val,
                    file_val,
                });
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
    use std::time::Duration;

    fn simple_job(id: Option<&str>, cmd: &str) -> BatchJob {
        BatchJob {
            id: id.map(str::to_string),
            cmd: cmd.to_string(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        }
    }

    #[tokio::test]
    async fn fail_fast_cancels_running_sleep_job_quickly() {
        let jobs = vec![simple_job(None, "false"), simple_job(None, "sleep 10")];
        let started = Instant::now();
        let out = run_batch_with_opts(jobs, Some(2), None, true).await;
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(500),
            "fail_fast batch took {elapsed:?}, expected < 500ms"
        );
        assert_eq!(out.results[0].as_ref().unwrap().exit_code, 1);
        let second_failed_or_cancelled = match &out.results[1] {
            Err(_) => true,
            Ok(r) => r.exit_code != 0,
        };
        assert!(second_failed_or_cancelled);
    }

    #[tokio::test]
    async fn dag_without_file_ref_creates_no_overflow_temp_file() {
        let count_overflow_files = || -> usize {
            fs::read_dir(std::env::temp_dir())
                .map(|entries| {
                    entries
                        .flatten()
                        .filter(|e| {
                            e.file_name()
                                .to_string_lossy()
                                .starts_with("fastsh-out-")
                        })
                        .count()
                })
                .unwrap_or(0)
        };

        let before = count_overflow_files();
        let mut consumer = simple_job(Some("b"), "env | grep -c '^FILE_' || true");
        consumer.after = vec!["a".to_string()];
        let jobs = vec![
            simple_job(Some("a"), "printf '%5000s' ''"),
            consumer,
        ];

        let out = run_batch_with_opts(jobs, Some(2), None, false).await;
        assert_eq!(out.results[1].as_ref().unwrap().stdout.trim(), "0");
        assert_eq!(count_overflow_files(), before);
    }

    #[test]
    fn resolve_ready_deps_deduplicates_allowed_files_across_wakeups() {
        let mut consumer = simple_job(Some("agg"), "echo ok");
        consumer.after = (1..=5).map(|i| format!("j{i}")).collect();

        let id_map: HashMap<String, usize> = (1..=5)
            .map(|i| (format!("j{i}"), i - 1))
            .collect();
        let mut states: Vec<Option<JobDone>> = vec![None; 5];

        for i in 0..4 {
            states[i] = Some(JobDone {
                ok: true,
                out_val: format!("out{i}"),
                file_val: Some(PathBuf::from(format!("C:\\temp\\out_{i}.txt"))),
            });
            assert!(matches!(
                resolve_ready_deps(&consumer, &id_map, &states),
                DepResolution::Pending
            ));
        }

        states[4] = Some(JobDone {
            ok: true,
            out_val: "out4".to_string(),
            file_val: Some(PathBuf::from("C:\\temp\\out_4.txt")),
        });
        match resolve_ready_deps(&consumer, &id_map, &states) {
            DepResolution::Ready {
                dep_env,
                dep_allowed_files,
            } => {
                assert_eq!(dep_allowed_files.len(), 5);
                let unique: HashSet<&PathBuf> = dep_allowed_files.iter().collect();
                assert_eq!(unique.len(), 5);
                assert_eq!(dep_env.len(), 10);
            }
            _ => panic!("expected Ready once all 5 dependencies finished"),
        }
    }
}
