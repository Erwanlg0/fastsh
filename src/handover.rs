//! A command that would outlive the longest tool call its host allows goes on as a session.
//!
//! The evaluation is a task of its own from the start. At the host's limit the request stops
//! waiting for it, so nothing is started twice and nothing moves between owners: the same job
//! objects, timeout and cache refresh stay in force until the command ends.

use std::any::Any;
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::session::{RunningOutput, SessionManager};
use crate::shell::{self, CancelHandle, RunOutput};

/// Starts the hint of a result whose command is still running, followed by the session id.
const STILL_RUNNING: &str = "still running as session ";

/// When the request must be answered, and who keeps what is still running then.
#[derive(Clone)]
pub(crate) struct HostDeadline {
    pub at: Instant,
    pub sessions: Arc<SessionManager>,
}

pub(crate) struct Job {
    pub cmd: String,
    pub cwd: Option<String>,
    pub timeout_ms: Option<u64>,
    pub root: Option<PathBuf>,
    pub env: HashMap<OsString, OsString>,
    pub allowed_read_files: Vec<PathBuf>,
    /// Released when the command ends, such as files it reads.
    pub keep: Option<Arc<dyn Any + Send + Sync>>,
}

/// Stops the command when the request is dropped before anyone took it over.
struct CancelOnDrop(Option<CancelHandle>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.take() {
            cancel.cancel();
        }
    }
}

/// The session a command went on in, when `out` is not its final result.
pub(crate) fn session_of(out: &RunOutput) -> Option<&str> {
    let rest = out.hint.as_deref()?.strip_prefix(STILL_RUNNING)?;
    rest.split(' ').next()
}

/// Runs `job` until it ends, `request` is cancelled or the host's deadline comes. A caller's
/// timeout that ends before the deadline works as always. One that ends later stays in force
/// after the handover.
pub(crate) async fn run(
    job: Job,
    request: Option<&CancelHandle>,
    host: &HostDeadline,
) -> anyhow::Result<RunOutput> {
    let start = Instant::now();
    let (_, host_decides) = crate::timeout_before(Some(host.at), job.timeout_ms);
    let label = (job.cmd.clone(), job.cwd.clone());
    let twin = host.sessions.still_running(&label);
    let output = RunningOutput::new();
    let cancel = CancelHandle::with_tap(output.tap());
    let mut unowned = CancelOnDrop(Some(cancel.clone()));
    let own = cancel.clone();
    let mut task = tokio::spawn(async move {
        let _keep = job.keep;
        shell::run_job(
            &job.cmd,
            job.cwd.as_deref(),
            job.timeout_ms,
            job.root.as_deref(),
            Some(&job.env),
            job.allowed_read_files,
            Some(own),
        )
        .await
    });

    enum First<T> {
        Ended(T),
        Cancelled,
        Deadline,
    }
    let cancelled = async {
        match request {
            Some(request) => request.cancelled().await,
            None => std::future::pending().await,
        }
    };
    let deadline = async {
        match host_decides {
            true => tokio::time::sleep_until(host.at.into()).await,
            false => std::future::pending().await,
        }
    };
    // One place decides between the end, a cancel and the handover, so only one can happen.
    let first = tokio::select! {
        biased;
        res = &mut task => First::Ended(res),
        _ = cancelled => First::Cancelled,
        _ = deadline => First::Deadline,
    };
    let by_host = match first {
        First::Ended(res) => {
            unowned.0 = None;
            let mut out = res??;
            if let Some(id) = twin {
                add_hint(
                    &mut out,
                    &format!("the same command is also running as session {id}"),
                );
            }
            return Ok(out);
        }
        First::Cancelled => false,
        First::Deadline => match host.sessions.adopt(&output, &cancel, label) {
            Some(adopted) => {
                unowned.0 = None;
                host.sessions.follow(output, cancel, task);
                return Ok(unfinished(
                    &adopted.id,
                    adopted.text,
                    adopted.dropped,
                    start.elapsed(),
                ));
            }
            None => true,
        },
    };
    cancel.cancel();
    let mut out = task.await??;
    unowned.0 = None;
    out.timed_out |= by_host;
    Ok(crate::mark_host_stop(out, by_host))
}

fn add_hint(out: &mut RunOutput, more: &str) {
    out.hint = Some(match out.hint.take().filter(|h| !h.is_empty()) {
        Some(hint) => format!("{hint} · {more}"),
        None => more.to_string(),
    });
}

fn unfinished(id: &str, text: String, dropped: u64, elapsed: Duration) -> RunOutput {
    let mut out = RunOutput {
        stdout: text,
        raw_stdout_bytes: None,
        stderr: String::new(),
        exit_code: 0,
        elapsed_ms: elapsed.as_millis(),
        elapsed_us: elapsed.as_micros(),
        used_builtin: false,
        used_external: true,
        reaped_helpers: 0,
        timed_out: false,
        web_tag: None,
        hint: Some(format!("{STILL_RUNNING}{id}")),
        source_ref: None,
        web_raw_bytes: 0,
        web_hits: 0,
        web_cached_hits: 0,
    };
    if dropped > 0 {
        add_hint(
            &mut out,
            &format!("the first {dropped} B of output were dropped"),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(cmd: &str, timeout_ms: Option<u64>) -> Job {
        Job {
            cmd: cmd.to_string(),
            cwd: None,
            timeout_ms,
            root: None,
            env: HashMap::new(),
            allowed_read_files: Vec::new(),
            keep: None,
        }
    }

    fn host(sessions: &Arc<SessionManager>, ms: u64) -> HostDeadline {
        HostDeadline {
            at: Instant::now() + Duration::from_millis(ms),
            sessions: sessions.clone(),
        }
    }

    /// Reads until the session is over. Returns everything it delivered.
    async fn read_to_end(sessions: &Arc<SessionManager>, id: &str) -> String {
        let (sessions, id) = (sessions.clone(), id.to_string());
        let read = move || {
            sessions
                .read_opts_cancel_cap(&id, None, Some("@exit"), Some(20_000), None, Some(0))
                .unwrap()
        };
        let text = tokio::task::spawn_blocking(read).await.unwrap();
        text.replace("\r\n", "\n")
    }

    /// What a session shows of `text` without its status line.
    fn body(text: &str) -> &str {
        &text[..text.rfind('[').unwrap()]
    }

    // Each line is one write: two pipes may otherwise mix within a line.
    const TICKS: &str = "python -c \"import time,sys\nfor i in range(12):\n  sys.stdout.write('t%d\\n' % i); sys.stdout.flush(); sys.stderr.write('e%d\\n' % i); sys.stderr.flush(); time.sleep(.25)\nsys.exit(3)\"";

    #[tokio::test(flavor = "multi_thread")]
    async fn every_kind_of_command_goes_on_and_loses_no_line() {
        let shapes = [
            (TICKS.to_string(), 3),
            (format!("echo first; {TICKS}; echo last"), 0),
            (format!("{TICKS} 2>&1 | cat"), 0),
            (format!("{{ {TICKS}; }} 2>&1"), 3),
            (format!("for i in 1; do ({TICKS}); done"), 3),
            (format!("x=$(echo a); {TICKS} | grep -v zzz; echo $x"), 0),
            (format!("{TICKS} & wait"), 0),
        ];
        let sessions = Arc::new(SessionManager::new());
        let all = shapes.iter().map(|(cmd, code)| {
            let sessions = sessions.clone();
            async move {
                let out = run(job(cmd, None), None, &host(&sessions, 1_800))
                    .await
                    .unwrap();
                let id = session_of(&out).unwrap_or_else(|| panic!("{cmd}: {out:?}"));
                // `grep` holds its own output back until its input ends.
                assert!(
                    out.stdout.contains("t0") || cmd.contains("grep"),
                    "{cmd}: {out:?}"
                );
                let rest = read_to_end(&sessions, id).await;
                let whole = format!("{}{}", out.stdout.replace("\r\n", "\n"), body(&rest));
                let count = |what: &str| whole.lines().filter(|l| *l == what).count();
                for i in 0..12 {
                    assert_eq!(count(&format!("t{i}")), 1, "{cmd}: {whole}");
                    assert_eq!(count(&format!("e{i}")), 1, "{cmd}: {whole}");
                }
                if !cmd.ends_with("wait") {
                    assert!(rest.contains(&format!("exited {code}]")), "{cmd}: {rest}");
                }
            }
        });
        futures::future::join_all(all).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_builtin_without_live_output_delivers_it_at_the_end() {
        let sessions = Arc::new(SessionManager::new());
        let out = run(job("sleep 1", None), None, &host(&sessions, 200))
            .await
            .unwrap();
        let rest = read_to_end(&sessions, session_of(&out).unwrap()).await;
        assert!(rest.contains("exited 0]"), "{rest}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_result_before_the_deadline_is_the_same_as_without_one() {
        let sessions = Arc::new(SessionManager::new());
        for cmd in [
            "echo a; echo b >&2; false",
            "python -c \"import sys; print('x'); print('y', file=sys.stderr); sys.exit(4)\"",
            "printf 'b\\na\\n' | sort | tee /dev/stderr",
            "x=$(python -c \"print(5)\" 2>&1); echo $((x+1))",
            "ls /no/such/dir_834; echo $?",
            "echo ${bad:?no value}",
            "f() { return 5; }; f",
            "nosuchprogram_834",
        ] {
            let with = run(job(cmd, None), None, &host(&sessions, 60_000)).await;
            let without = shell::run_job(cmd, None, None, None, None, Vec::new(), None).await;
            let key = |r: anyhow::Result<RunOutput>| match r {
                Ok(o) => (
                    o.stdout,
                    o.stderr,
                    o.exit_code,
                    o.used_builtin,
                    o.used_external,
                ),
                Err(e) => (String::new(), e.to_string(), -1, false, false),
            };
            assert_eq!(key(with), key(without), "{cmd}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_callers_timeout_keeps_running_after_the_handover() {
        let sessions = Arc::new(SessionManager::new());
        let early = run(job(TICKS, Some(700)), None, &host(&sessions, 1_500))
            .await
            .unwrap();
        assert!(early.timed_out && session_of(&early).is_none(), "{early:?}");
        let late = run(job(TICKS, Some(1_600)), None, &host(&sessions, 900))
            .await
            .unwrap();
        let rest = read_to_end(&sessions, session_of(&late).unwrap()).await;
        assert!(
            rest.contains("ended by its timeout_ms") && rest.contains("exited 124]"),
            "{rest}"
        );
        assert!(!rest.contains("t11"), "{rest}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn without_a_free_session_the_command_is_stopped_with_its_output() {
        let sessions = Arc::new(SessionManager::with_max_sessions(1));
        let first = run(job(TICKS, None), None, &host(&sessions, 700))
            .await
            .unwrap();
        assert!(session_of(&first).is_some());
        let second = run(job(TICKS, None), None, &host(&sessions, 1_200))
            .await
            .unwrap();
        assert!(
            session_of(&second).is_none() && crate::is_host_stop(&second),
            "{second:?}"
        );
        assert!(
            second.stdout.contains("t0") && second.timed_out,
            "{second:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_closing_note_does_not_push_out_unread_output() {
        let cmd = "python -c \"import sys,time; time.sleep(.8); sys.stdout.write('FIRST'+'x'*3000000); sys.stdout.flush(); time.sleep(20)\"";
        let sessions = Arc::new(SessionManager::new());
        // Leave enough margin after `sleep(.8)` for Python startup + 3 MB pipe flush under parallel CI load.
        let out = run(job(cmd, Some(5_000)), None, &host(&sessions, 500))
            .await
            .unwrap();
        let rest = read_to_end(&sessions, session_of(&out).unwrap()).await;
        assert!(
            rest.starts_with("FIRSTx"),
            "{}",
            &rest[..rest.len().min(80)]
        );
        assert!(rest.len() > 3_000_000 && rest.contains("ended by its timeout_ms"));
    }

    /// A file that a command appends to for as long as it lives.
    fn beating(name: &str) -> (PathBuf, String) {
        let file = std::env::temp_dir().join(format!("fastsh_{name}_{}", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let cmd = format!(
            "python -c \"import time\nfor i in range(200):\n  open(r'{}','a').write('x'); time.sleep(.05)\"",
            file.display()
        );
        (file, cmd)
    }

    /// Waits for the first write. On a busy machine the program can take seconds to start, and
    /// ending it before then would leave nothing to tell "ended" from "never ran".
    async fn started(file: &std::path::Path) {
        for _ in 0..500 {
            if std::fs::metadata(file).is_ok_and(|m| m.len() > 0) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the command never ran");
    }

    async fn assert_ended(file: &std::path::Path) {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let size = || std::fs::metadata(file).map_or(0, |m| m.len());
        let before = size();
        assert!(before > 0, "the command never ran");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(before, size(), "the command still runs");
        let _ = std::fs::remove_file(file);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn kill_cancel_and_a_dropped_request_end_the_command() {
        let sessions = Arc::new(SessionManager::new());
        let (file, cmd) = beating("kill");
        let out = run(job(&cmd, None), None, &host(&sessions, 900))
            .await
            .unwrap();
        let (id, s) = (session_of(&out).unwrap().to_string(), sessions.clone());
        started(&file).await;
        tokio::task::spawn_blocking(move || s.kill(&id).unwrap())
            .await
            .unwrap();
        assert_ended(&file).await;

        let (file, cmd) = beating("cancel");
        let request = CancelHandle::new();
        let (r, h) = (request.clone(), host(&sessions, 5_000));
        let running = tokio::spawn(async move { run(job(&cmd, None), Some(&r), &h).await });
        started(&file).await;
        request.cancel();
        let out = running.await.unwrap().unwrap();
        assert!(session_of(&out).is_none() && !out.timed_out && out.exit_code == 124);
        assert_ended(&file).await;

        let (file, cmd) = beating("drop");
        let h = host(&sessions, 5_000);
        tokio::select! {
            _ = run(job(&cmd, None), None, &h) => {}
            () = started(&file) => {}
        }
        assert_ended(&file).await;
        assert!(sessions.list().unwrap().contains("no active sessions"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_nobody_reads_ends_and_reading_keeps_it() {
        let sessions = Arc::new(SessionManager::with_unread_limit(Duration::from_millis(
            1_200,
        )));
        let (file, cmd) = beating("unread");
        let out = run(job(&cmd, None), None, &host(&sessions, 500))
            .await
            .unwrap();
        let id = session_of(&out).unwrap().to_string();
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let text = sessions.read_opts(&id, Some(0), None, None).unwrap();
            assert!(text.contains("running"), "{text}");
        }
        tokio::time::sleep(Duration::from_millis(1_700)).await;
        let text = sessions.read_opts(&id, Some(0), None, None).unwrap();
        assert!(
            text.contains("nobody read it") && text.contains("exited 124]"),
            "{text}"
        );
        assert_ended(&file).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_repeat_is_told_about_the_first_run() {
        let sessions = Arc::new(SessionManager::new());
        let first = run(job("sleep 3", None), None, &host(&sessions, 100))
            .await
            .unwrap();
        let again = run(job("sleep 3", None), None, &host(&sessions, 10_000))
            .await
            .unwrap();
        let id = session_of(&first).unwrap();
        assert!(again
            .hint
            .unwrap()
            .contains(&format!("also running as session {id}")));
    }
}
