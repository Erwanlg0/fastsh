//! Stops a built-in that would use up the computer's memory.
//!
//! Built-ins run inside the fastsh process. When one of them asks for more memory than there is,
//! the whole process ends, and with it every other command and session of the MCP server. So `awk`
//! and `jq` ask here first, and one runaway script ends with an ordinary error.

use std::cell::Cell;

use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// The most a single value may take, and the most fastsh may grow while one script runs.
const MOST_FOR_ONE_VALUE: usize = 256 << 20;
const MOST_FOR_ONE_SCRIPT: u64 = 2 << 30;
/// Asking Windows takes about a microsecond, so it is asked once per this many new bytes.
const LOOK_EVERY: usize = 32 << 20;

pub(crate) struct MemoryWatch {
    /// How much memory the process may use before the script has to stop.
    limit: u64,
    unseen: Cell<usize>,
}

impl Default for MemoryWatch {
    fn default() -> Self {
        let room = available().map_or(MOST_FOR_ONE_SCRIPT, |free| free / 2);
        Self::with_limit(used().saturating_add(room.min(MOST_FOR_ONE_SCRIPT)))
    }
}

impl MemoryWatch {
    fn with_limit(limit: u64) -> Self {
        Self {
            limit,
            unseen: Cell::new(0),
        }
    }

    /// Whether a new value of `bytes` may be built. Ask before building it.
    pub(crate) fn allows(&self, bytes: usize) -> bool {
        if bytes > MOST_FOR_ONE_VALUE {
            return false;
        }
        let unseen = self.unseen.get() + bytes;
        if unseen < LOOK_EVERY {
            self.unseen.set(unseen);
            return true;
        }
        self.unseen.set(0);
        used().saturating_add(bytes as u64) <= self.limit
    }
}

/// Memory the process has asked Windows for, or 0 when Windows does not say.
fn used() -> u64 {
    // SAFETY: the struct is plain data and `cb` is its real size.
    unsafe {
        let mut info: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        info.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut info, info.cb) == 0 {
            return 0;
        }
        info.PagefileUsage as u64
    }
}

/// Memory Windows can still hand out (free RAM and page file).
fn available() -> Option<u64> {
    // SAFETY: the struct is plain data and `dwLength` is its real size.
    unsafe {
        let mut status: MEMORYSTATUSEX = std::mem::zeroed();
        status.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        (GlobalMemoryStatusEx(&mut status) != 0).then_some(status.ullAvailPageFile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_is_stopped_before_memory_runs_out() {
        assert!(used() > 0 && available().is_some());
        let roomy = MemoryWatch::default();
        assert!(roomy.allows(MOST_FOR_ONE_VALUE));
        assert!(!roomy.allows(MOST_FOR_ONE_VALUE + 1), "one value is too large");

        // Small values are not looked at one by one, but they add up.
        let full = MemoryWatch::with_limit(1);
        let small = LOOK_EVERY / 4;
        let answers: Vec<bool> = (0..4).map(|_| full.allows(small)).collect();
        assert_eq!(answers, [true, true, true, false]);
        assert!(full.allows(small), "the count starts again after each look");
    }
}
