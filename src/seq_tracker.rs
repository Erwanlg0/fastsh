use std::sync::Mutex;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(30);
const HINT_COOLDOWN: Duration = Duration::from_secs(60);
const TRIGGER_COUNT: u32 = 2;

pub(crate) const SEQUENTIAL_BATCH_TIP: &str = "tip: batch independent reads in 1 run_batch";

#[derive(Default)]
struct TrackerState {
    last_readonly_at: Option<Instant>,
    consecutive_reads: u32,
    last_hint_at: Option<Instant>,
}

/// Outcome of recording one `run` call in the sequential-read tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SequentialCheck {
    /// True when this call is the >=2nd consecutive read-only `run` within 30s.
    pub is_chain: bool,
    /// True when the compact batching tip should be appended (respects anti-spam cooldown).
    pub emit_tip: bool,
}

/// Lightweight in-memory tracker for consecutive read-only `run` calls inside one MCP session.
#[derive(Default)]
pub(crate) struct SequentialReadTracker {
    state: Mutex<TrackerState>,
}

impl SequentialReadTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn record_run(&self, cmd: &str) -> SequentialCheck {
        self.record_run_at(cmd, Instant::now())
    }

    pub(crate) fn reset_on_batch(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.consecutive_reads = 0;
            guard.last_readonly_at = None;
        }
    }

    fn record_run_at(&self, cmd: &str, now: Instant) -> SequentialCheck {
        let Ok(mut guard) = self.state.lock() else {
            return SequentialCheck {
                is_chain: false,
                emit_tip: false,
            };
        };
        if !is_readonly_command(cmd) {
            guard.consecutive_reads = 0;
            guard.last_readonly_at = None;
            return SequentialCheck {
                is_chain: false,
                emit_tip: false,
            };
        }

        let within_window = guard
            .last_readonly_at
            .is_some_and(|prev| now.saturating_duration_since(prev) <= WINDOW);
        guard.consecutive_reads = if within_window {
            guard.consecutive_reads.saturating_add(1)
        } else {
            1
        };
        guard.last_readonly_at = Some(now);

        let is_chain = guard.consecutive_reads >= TRIGGER_COUNT;
        let cooldown_ok = guard
            .last_hint_at
            .is_none_or(|prev| now.saturating_duration_since(prev) >= HINT_COOLDOWN);
        let emit_tip = is_chain && cooldown_ok;
        if emit_tip {
            guard.last_hint_at = Some(now);
        }
        SequentialCheck { is_chain, emit_tip }
    }
}

/// Conservative classifier for read-only inspection commands eligible for `run_batch`.
pub(crate) fn is_readonly_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.contains('>') || trimmed.contains("&&") || trimmed.contains(';') {
        return false;
    }
    let mut tokens = trimmed.split_whitespace();
    let Some(first) = tokens.next() else {
        return false;
    };
    let verb = first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(first)
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    match verb.as_str() {
        "rg" | "grep" | "fd" | "find" | "slice" | "outline" | "cat" | "head" | "tail" | "ls"
        | "dir" | "stat" | "wc" | "diff" | "nl" | "file" | "which" | "sha256sum" | "md5sum" => true,
        "git" => matches!(
            tokens.next(),
            Some("status" | "diff" | "log" | "show" | "branch" | "rev-parse" | "ls-files" | "blame")
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_consecutive_readonly_runs_and_resets_on_batch_or_mutation() {
        let tracker = SequentialReadTracker::new();
        let t0 = Instant::now();

        let c1 = tracker.record_run_at("slice src/a.rs:1-20", t0);
        assert_eq!(c1, SequentialCheck { is_chain: false, emit_tip: false });

        let c2 = tracker.record_run_at("rg -n foo src/", t0 + Duration::from_secs(5));
        assert_eq!(c2, SequentialCheck { is_chain: true, emit_tip: true });

        // Third call within cooldown: still a chain, but tip is throttled.
        let c3 = tracker.record_run_at("outline src/b.rs", t0 + Duration::from_secs(10));
        assert_eq!(c3, SequentialCheck { is_chain: true, emit_tip: false });

        // Calling run_batch resets the chain.
        tracker.reset_on_batch();
        let c4 = tracker.record_run_at("cat src/c.rs", t0 + Duration::from_secs(12));
        assert_eq!(c4, SequentialCheck { is_chain: false, emit_tip: false });

        // Mutating command resets the chain.
        let m = tracker.record_run_at("cargo test", t0 + Duration::from_secs(15));
        assert_eq!(m, SequentialCheck { is_chain: false, emit_tip: false });
        assert!(!is_readonly_command("cat a.txt > b.txt"));
        assert!(is_readonly_command("git status"));
        assert!(!is_readonly_command("git commit -m test"));
    }
}
