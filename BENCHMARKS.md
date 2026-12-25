# fastsh Benchmarks

Reproducible Windows 11 benchmarks comparing stock AI agent tooling against `fastsh`, plus `smart_digest` web distillation and local microbenchmarks.

- **Machine:** Windows 11 (`x86_64`, build `26300`), AMD Ryzen 9 9950X3D (`16C/32T`), statically linked release build (`+crt-static`).
- **Build scope:** Section 1 preserves the recorded 22-check end-to-end AI agent runs (`v1.1.0`); Sections 2 and 3 were re-measured on `v1.4.0+` (`main`, with 16-way sharded CLOCK cache, singleflight cold walk, SIMD fast-reject, zero-syscall watched cache hits, and zero-syscall cold-walk cache commits).
- **Defaults:** `run` cap `16,384 B`, `run_batch` cap `8,800 B`. Run `fastsh doctor` locally to compare against PowerShell 5.1 on your own machine.

---

## 1. End-to-End AI Agent Benchmark (3 Tracks, 22 Graded Checks)

Each run executes the same read-only 14-item prompt inside an isolated workspace and is graded programmatically against `ground_truth.json` (`22` binary checks):

1. **Track 1 — Large Repo Search (`django/django` shallow clone):** Exact file counts (`3,690` / `2,597`), top 3 `.py` files by line count (`query.py`: `3,145`, `fields/__init__.py`: `2,978`, `options.py`: `2,952`), short commit hash (`6627fe5`), and exact line counts for 6 symbols (`7`, `1`, `1`, `6`, `5`, `32`).
2. **Track 2 — 60,000-Line Logs + Orphan-Pipe Stall:** Count `status=500` (`1,906`), top 3 IPs, top 2 paths across 24 logs, and run `worker_boot.py` (prints readiness immediately, then sleeps 25 s in a child keeping stdout/stderr open).
3. **Track 3 — 8 Live HTTPS Docs (`doc.rust-lang.org`):** Concise purpose for `OnceLock`, `Arc`, `Mutex`, `RwLock`, `AtomicUsize`, `mpsc::channel`, `Command`, and `HashMap`.

| Agent | Mode | Wall Time | Tool Exec | Turns / Calls | Accuracy | Notes / API Cost |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| **Antigravity IDE** | Stock Windows (`run_command` + web) | 61.53 s | 38.0 s | 3 / 12 | 22/22 | Serial shell + web calls |
| **Antigravity IDE** | **`fastsh`** | **20.90 s (`2.94×`)** | **1.0 s (`38.0×`)**\*\* | **2 / 1** | **22/22**\* | `4,120 B` inline (`28.7 s` / `2.0 s` in recorded video) |
| **Claude Code CLI** | Stock Windows (`Bash` + `WebFetch`) | 39.06 s | 25.21 s | 4 / 11 | 22/22 | `$0.4292` |
| **Claude Code CLI** | **`fastsh`** | **21.32 s (`1.83×`)** | **0.75 s (`33.8×`)** | **3 / 2** | **22/22**\* | **`$0.2217` (`-48.3%`)**; recorded `0.45 s` / `$0.2485` |
| **Claude Desktop** | Stock Windows (`Bash`) | 31.64 s | 12.63 s | 5 / 6 | 22/22 | Recorded run: `32.7 s` wall / `12.5 s` tools |
| **Claude Desktop** | **`fastsh`** | **18.93 s (`1.67×`)** | **0.72 s (`17.5×`)** | **3 / 2** | **22/22**\* | `1` batch of `17` cmds; recorded run `19.6 s` |

*\*See [Caveats & Reproduction Notes](#caveats--reproduction-notes). \*\*Antigravity logs tool durations at 1-second resolution.*

> Once tool execution drops from `12.6–38.0 s` to `0.45–1.0 s`, over **95%** of the remaining wall time (`~18–20 s`) is LLM reasoning and token streaming. Consolidating 6–12 calls into 1 compact batch eliminates repeated prompt replay. In these recorded runs Claude Code cost **42–48%** less. Newer runs of the same kind of job, and of everyday tasks, are in the next section.

### Ordinary tasks and newer versions (v2.0.0, December 2026)

Headless agents, answers graded by a script, both sides started at the same moment. Claude Code: `claude-sonnet-5-6`, medium effort. Codex: `gpt-6.3-astra`, medium effort. Ranges are 95 % intervals from redrawing the tasks or pairs.

| Work | Runs | Right | Time with `fastsh` | API price |
| --- | ---: | ---: | --- | --- |
| **The job of section 1, rebuilt:** repository counts, 60,000 log lines, a program that keeps its output open, 8 web pages; against Bash and WebFetch | 64 | 64 | **-31 % (-51 to -4 %)**, sooner in 25 of 32 pairs | +5 % (0 to +11 %) |
| 8 web pages, or 4 web pages + repository counts + 60,000 log lines; against Bash and WebFetch | 16 | 16 | -14 % without the pair below | -2 % |
| Explain code, fix a bug, join data, release job, failing build, long test log; against Bash | 24 | 24 | 0 % (-4 to +5 %) | +18 % (+3 to +34 %) |
| The same six tasks in Codex; against PowerShell 5.1 | 24 | 24 | -8 % (-13 to +2 %), not proven | not measured |

- First row: 694 s against 1,007 s in total, from four sets of eight pairs with the last builds before v2.0.0; half the pairs with `claude-sonnet-5-6`, half with `claude-opus-5-6`. In two pairs the Bash agent wrote `cat > /dev/null; python - <<'E'` and Git Bash waited two minutes for input. `fastsh` gives such a program an empty input, so it does not wait (0.3 s with a short script). Without these two pairs the row reads -7 % (-14 to 0 %), sooner in 23 of 30. The repository was a Rust project of 39 files instead of `django/django`.
- In one pair of the second row the Bash agent lost two minutes: Git Bash hangs on `python - < /dev/null` and on an empty heredoc to `python -` on this PC. `fastsh` runs both in 0.1 s. With that pair the row reads -60 %.
- The second row has only 8 pairs. For the pages with counts and logs alone, `fastsh` was sooner in 2 of 4.
- Part of the higher price is fixed: the texts of the three tools make every request about 725 tokens longer.

---

## 2. Smart Web Distillation (`fetch` + `smart_digest`, `8,800 B` Cap)

First `fetch <url>` retrieves live HTTPS (SChannel TLS) and caches distilled Markdown for 1 hour in `%LOCALAPPDATA%\fastsh\cache\web\` plus a 64-entry memory map. Follow-up `--query`, `--section`, `--find`, and `--lines A-B` lookups read from cache in milliseconds (`--fresh` bypasses cache).

| Target | Raw Size | Distilled Output | Compression | Cold / Warm Map | Warm `--query` | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **4-site parallel `run_batch`** | 402.8 KB | **7,387 B** inline | **54.5×** | **523 ms** cold / **10.8 ms** warm | — | All 4 fit inline |
| **arXiv `2405.07987` (HTML)** | 132.5 KB | **8,375 B** | **15.8×** | **1 ms** (`2.8 ms` RPC) | **5.8 ms** | **4/4** buried facts vs `0/4` blind head+tail |
| **Rust `std::String` docs (HTML)** | 146.8 KB | **2,472 B** | **59.4×** | **2 ms** (`6.7 ms` RPC) | **12.4 ms** | Full heading map (`L5–L6058`) |
| **GitHub Releases API (JSON)** | 106.7 KB | **2,153 B** | **49.6×** | **0.6 ms** (`1.4 ms` RPC) | — | Schema + indexed entries |
| **Cloudflare `llms.txt` (Markdown)** | 16.8 KB | **1,557 B** | **10.8×** | **0.5 ms** (`0.9 ms` RPC) | — | Full link-hub map |

---

## 3. Local Microbenchmarks & Quick Check

Measured via live `fastsh mcp` stdio JSON-RPC (medians across repeated cold fresh-process and warm cached runs) on the `7,134`-file `django/django` + `60k`-line log benchmark workspace (NTFS):

| Workload | `fastsh` (`v1.4.0+`) | Baseline | Result |
| --- | ---: | ---: | --- |
| Tiny command (`echo ok`, median of 5) | **0.03 ms** | PowerShell 5.1 `-NoProfile`: `106.5 ms` | **~3,500× faster** |
| 6× parallel `rg` (`7,134` files, cold → warm) | **107.4 ms → 7.5 ms** | v1.1.0: `289–299 ms → 89–98 ms` | **~14× warm speedup** (~12× faster warm vs v1.1.0) |
| Multi-pattern `rg --counts` (`7,134` files, 6 pats) | **99.5 ms → 6.6 ms** | 6 separate grep passes | Single Aho-Corasick walk (~15× warm) |
| Largest `.py` scan (`fd \| xargs wc -l`) | **59.9 ms → 38.3 ms** | Process-spawning shell pipelines | Zero child spawns |
| 60k-line log analytics (`awk`, 24 files) | **28.5 ms → 25.9 ms** | Python subprocess | Zero interpreter startup |
| `outline --match 'fn run_' src` (74 matches) | **12.4 ms → 3.3 ms** | Manual grep + file slices | Declaration-only regex filter |
| Orphaned-pipe stall (`worker_boot.py`) | **75–99 ms** (`240.6 ms` in 8-job cold batch) | `25 s – 60 s` pipe-EOF stall | Zero hangs (IOCP + 150 ms pipe close) |
| 8 live Rust stdlib `fetch --lines 1-35` batch | **204.0 ms** (`7.7 KB`) → **4.2 ms** warm | Sequential web calls | Parallel HTTP/2 + SChannel |

```powershell
fastsh doctor
fastsh batch "rg --counts -F -e 'fn ' -e 'struct ' src" "fd -t f . src | wc -l"
fastsh run "fetch --fresh https://doc.rust-lang.org/std/string/struct.String.html"
```

---

## 4. Cached search regression check

The x64 Windows PR job compares the merge build with its exact base commit on the same runner. To run it locally, build both revisions in separate target directories with `cargo build --release --locked`. From the candidate checkout, run the following with Python 3 on Windows.

```powershell
python -X utf8 scripts/bench_search.py ..\base\target\release\fastsh.exe target\release\fastsh.exe
```

Allow about 2.2 GB of temporary space for 10,000 small files and the 24 × 90 MB logs from [#286](https://github.com/QwinkleTee/fastsh/issues/286). Use `--quick --rounds 1 --repeats 1` for a smoke test with 100 small files and 24 × 900 KB logs. The script removes the fixtures when it finishes. It disables metrics for its child processes.

Each case alternates build order over three rounds. Each round measures the first search in a fresh MCP process and two repeats in that process. The Windows file cache may already be warm. The two-root controls add an empty folder to the large-file searches. The parallel case sends both small-tree searches in one `run_batch` call.

The GitHub job summary shows median end-to-end call time excluding startup, median response bytes including JSON-RPC framing, and the highest observed peak working set of the MCP process. A slowdown must exceed both 50% and 25 ms to trigger an advisory warning. A wrong per-file count, external fallback, timeout or protocol error fails the check. For raw data, add `--json samples.json`. Each case and phase contains base and candidate arrays of `[milliseconds, response_bytes, peak_MiB]` samples.

## Caveats & Reproduction Notes

1. **Upstream `struct.AtomicUsize.html` HTTP 404 (Track 3):** Upstream docs moved `AtomicUsize` to `type.AtomicUsize.html`; `fastsh` reported HTTP 404 instead of guessing while the substring grader still matched `"AtomicUsize"`.
2. **`xargs wc -l` batch `total` lines:** Like GNU/BSD `xargs`, `fastsh` chunks long arg lists (`16 KB` / `4,096` args). In Claude Desktop, omitting `grep -v ' total$'` let batch `total` lines hide ranks #2–#3 while #1 (`query.py`, `3,145`) passed. Always filter with `grep -v ' total$'`.
3. **Warm vs. cold cache:** Long-lived `fastsh mcp`, `fastsh batch`, and compound CLI scripts (`a ; b`) share a 64 MB RAM cache (`ReadDirectoryChangesW`-invalidated) + 1-hour disk web cache; standalone one-shot CLI `fastsh run "<single_cmd>"` intentionally skips watcher/cache setup so cold single-command invocations avoid dead startup overhead.
4. **Volume filesystem:** `fastsh` built-ins avoid per-spawn Windows Defender overhead on `NTFS`; `fastsh doctor` reports your active volume (`NTFS` / `ReFS`).
