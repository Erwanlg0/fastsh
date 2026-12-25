//! Opt-in analysis of the existing ledger. No command, signature or project
//! identifier leaves this module in either report format.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use serde::Serialize;

use super::{
    read_events_from_path_window, snapshot_min_ts, DateRange, MetricEvent, TimeWindow,
    BYTES_PER_TOKEN, LOOP_WINDOW_MS,
};

const BATCH_GAP_MS: u64 = 10_000;

#[derive(Default, Debug, Serialize)]
pub struct WasteReport {
    window: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    from_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    to_date: Option<String>,
    eligible_reads: u64,
    repeated_reads: u64,
    repeated_cat: u64,
    repeated_after_spill: u64,
    possible_batch_pairs: u64,
    repeat_sent_b: u64,
    est_repeat_tokens: u64,
    suggestions: Vec<&'static str>,
}

pub fn from_ledger(path: &Path, window: TimeWindow, range: DateRange, now: u64) -> WasteReport {
    let start = snapshot_min_ts(window, range, now);
    let mut ledger = read_events_from_path_window(path, start);
    if let Some(end) = range.bounds_ms().1 {
        ledger.events.retain(|e| e.ts <= end);
    }
    let mut report = analyze(&ledger.events);
    report.window = if range.is_empty() {
        window.label()
    } else {
        "custom"
    };
    report.from_date = range.from.map(|d| d.to_string());
    report.to_date = range.to.map(|d| d.to_string());
    report
}

fn eligible(e: &MetricEvent) -> bool {
    e.tool == "run"
        && e.client != "cli"
        && e.jobs == 1
        && e.builtin == 1
        && e.external == 0
        && e.failed == 0
        && e.timed_out == 0
        && !e.cancelled
        && !e.op_sig.is_empty()
        && matches!(e.ops.as_slice(), [op] if matches!(op.as_str(),
            "cat" | "head" | "tail" | "slice" | "outline" | "rg" | "grep" | "ls" | "fd" | "stat" | "wc"))
}

#[derive(Default)]
struct History<'a> {
    by_signature: HashMap<&'a str, &'a MetricEvent>,
    previous: Option<&'a MetricEvent>,
}

fn analyze(events: &[MetricEvent]) -> WasteReport {
    let mut report = WasteReport::default();
    let mut ordered: Vec<_> = events.iter().collect();
    // Ledger writes from different servers can arrive out of order. Keep
    // ledger order for ties and never match across projects or clients.
    ordered.sort_by_key(|e| e.ts);
    let mut projects: HashMap<&str, HashMap<&str, History<'_>>> = HashMap::new();
    for e in ordered {
        if !eligible(e) {
            // Even another client's write can invalidate earlier reads. Treat
            // unknown commands, batches and failed calls as boundaries too.
            projects.remove(e.project.as_str());
            continue;
        }
        report.eligible_reads += 1;
        let history = projects
            .entry(&e.project)
            .or_default()
            .entry(&e.client)
            .or_default();
        let start = e.ts.saturating_sub(e.ms);
        let last = history.by_signature.insert(&e.op_sig, e);
        let previous = history.previous.replace(e);
        if let Some(read) = last.filter(|read| {
            read.ts <= start && e.ts - read.ts <= LOOP_WINDOW_MS
                // Allow the timing footer to grow or shrink by a few digits.
                && e.effective_raw_b.abs_diff(read.effective_raw_b) <= 4
        }) {
            report.repeated_reads += 1;
            report.repeat_sent_b = report.repeat_sent_b.saturating_add(e.sent_b);
            if read.spilled {
                report.repeated_after_spill += 1;
            } else if e.ops[0] == "cat" && !e.spilled {
                report.repeated_cat += 1;
            }
        } else if previous.is_some_and(|p| {
            !p.spilled
                && !e.spilled
                && p.op_sig != e.op_sig
                && p.ts <= start
                && start - p.ts <= BATCH_GAP_MS
        }) {
            report.possible_batch_pairs += 1;
        }
    }
    report.est_repeat_tokens = report.repeat_sent_b / BYTES_PER_TOKEN;
    if report.repeated_reads > 0 {
        report
            .suggestions
            .push("Reuse recent results when the inputs are unchanged.");
    }
    if report.repeated_cat > 0 {
        report
            .suggestions
            .push("Locate definitions with outline and read only the needed lines with slice.");
    }
    if report.repeated_after_spill > 0 {
        report
            .suggestions
            .push("Follow the spill cursor with slice or search the spill handle with rg.");
    }
    if report.possible_batch_pairs > 0 {
        report
            .suggestions
            .push("Group adjacent reads in run_batch when neither needs the other's result.");
    }
    report
}

impl fmt::Display for WasteReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Possible redundant agent reads ({})", self.window)?;
        writeln!(
            f,
            "  Eligible reads                  {}",
            self.eligible_reads
        )?;
        writeln!(
            f,
            "  Repeated reads within 5 min     {}",
            self.repeated_reads
        )?;
        writeln!(f, "    Repeated unspilled cat calls  {}", self.repeated_cat)?;
        writeln!(
            f,
            "    Repeats after a spill         {}",
            self.repeated_after_spill
        )?;
        writeln!(
            f,
            "  Possible batch pairs            {}",
            self.possible_batch_pairs
        )?;
        writeln!(
            f,
            "  Replies to repeats              {} bytes (~{} tokens)",
            self.repeat_sent_b, self.est_repeat_tokens
        )?;
        writeln!(
            f,
            "Similar sizes can hide changes. Some repeats and sequential reads are necessary."
        )?;
        for tip in &self.suggestions {
            writeln!(f, "  - {tip}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::{build_run_event, ledger_lock_path, tests::mk_run_out};
    use crate::output::FormattedOutput;
    use std::fs;

    fn read(ts: u64, cmd: &str) -> MetricEvent {
        let out = mk_run_out("sample", false, 0, 0, 0);
        let formatted = FormattedOutput {
            text: "sample".into(),
            raw_bytes: 420,
            sent_bytes: 420,
            spilled: false,
        };
        let mut event = build_run_event(
            "codex",
            "run",
            cmd,
            Some("private-project"),
            &out,
            &formatted,
        );
        event.ts = ts;
        event
    }

    #[test]
    fn counts_repeats_once_and_never_renders_identifiers() {
        let a = read(100, "cat private.txt");
        let b = read(200, "outline other.rs");
        let mut c = read(300, "cat private.txt");
        c.effective_raw_b += 1;
        let mut d = read(400, "rg secret-query");
        d.spilled = true;
        d.sent_b = 200;
        let mut e = d.clone();
        e.ts = 500;
        let sig = a.op_sig.clone();
        let report = analyze(&[b, a, c, e, d]);
        assert_eq!(report.eligible_reads, 5);
        assert_eq!(report.repeated_reads, 2);
        assert_eq!(report.repeated_cat, 1);
        assert_eq!(report.repeated_after_spill, 1);
        assert_eq!(report.possible_batch_pairs, 1);
        assert_eq!(report.repeat_sent_b, 620);
        assert_eq!(report.est_repeat_tokens, 155);
        for rendered in [report.to_string(), serde_json::to_string(&report).unwrap()] {
            for forbidden in ["private", "secret-query", "codex", "op_sig", &sig] {
                assert!(!rendered.contains(forbidden));
            }
            for tip in ["outline", "slice", "run_batch"] {
                assert!(rendered.contains(tip));
            }
        }
    }

    #[test]
    fn changes_failures_and_other_tools_break_read_sequences() {
        let a = read(100, "cat a");
        let b = read(300, "cat a");
        let mut write = read(200, "touch a");
        write.client = "another".into();
        let mut failed = read(200, "cat a");
        failed.failed = 1;
        let mut timed = read(200, "cat a");
        timed.timed_out = 1;
        let mut cancelled = read(200, "cat a");
        cancelled.cancelled = true;
        let mut batch = read(200, "cat a");
        batch.tool = "batch".into();
        let mut empty = read(200, "cat a");
        empty.op_sig.clear();
        for boundary in [
            write,
            failed,
            timed,
            cancelled,
            batch,
            empty,
            read(200, "cat a | wc -l"),
        ] {
            let r = analyze(&[a.clone(), boundary, b.clone()]);
            assert_eq!(r.eligible_reads, 2);
            assert!(r.suggestions.is_empty());
        }
    }

    #[test]
    fn ignores_overlapping_stale_changed_and_unrelated_reads() {
        let first = read(100, "cat a");
        let mut client = read(200, "cat a");
        client.client = "other".into();
        let mut project = read(200, "cat a");
        project.project = "another".into();
        let mut changed = read(200, "cat a");
        changed.effective_raw_b += 50;
        for next in [
            client,
            project,
            changed,
            read(101, "cat a"),
            read(101, "cat b"),
            read(101 + LOOP_WINDOW_MS, "cat a"),
            read(120 + BATCH_GAP_MS, "cat b"),
        ] {
            assert!(analyze(&[first.clone(), next]).suggestions.is_empty());
        }
    }

    #[test]
    fn ledger_respects_custom_dates_and_rolling_window_without_rewriting() {
        let path = std::env::temp_dir().join(format!("fastsh-waste-{}.jsonl", std::process::id()));
        let range = DateRange::parse(Some("2025-02-01"), Some("2025-02-01")).unwrap();
        let (lo, hi) = range.bounds_ms();
        let (lo, hi) = (lo.unwrap(), hi.unwrap());
        let data = [lo - 20, lo, lo + 20, hi, hi + 20]
            .iter()
            .map(|&ts| serde_json::to_string(&read(ts, "cat a")).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&path, &data).unwrap();
        let now = hi + 2 * 86_400_000;
        let day = from_ledger(&path, TimeWindow::H24, range, now);
        assert_eq!(day.window, "custom");
        assert_eq!(day.eligible_reads, 3);
        assert_eq!(day.repeated_reads, 1);
        let empty = from_ledger(&path, TimeWindow::H24, DateRange::default(), now);
        assert_eq!(empty.eligible_reads, 0);
        assert!(empty.suggestions.is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap(), data);
        fs::remove_file(&path).unwrap();
        let _ = fs::remove_file(ledger_lock_path(&path));
    }
}
