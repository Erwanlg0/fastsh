# AGENTS.md — AI Agent Guide for `fastsh`

Guide for coding agents using `fastsh` MCP or modifying this repository.

---

## 1. Using `fastsh` MCP

Strictly **3 tools** (zero `anyOf`/`oneOf`):

| Tool | Use | Key Parameters & Defaults |
| --- | --- | --- |
| `run` | Single POSIX/bash command | `cmd`, `cwd?`, `timeout_ms?`, `compact?` (`false`), `max_output_bytes?` (`8800` Antigravity/unknown, `16384` Claude/Codex/Cursor) |
| `run_batch` | Parallel (`cmds`) or DAG (`jobs`: `id`, `after`, `after_any`, `reserve_output_bytes`, `$OUT_<id>`, quoted `"$FILE_<id>"`, `fail_fast` skips unstarted non-`after_any` jobs) | Default budget **`8,800 B`** (JSON-escaped wire cap `<= 9,200 B` on Antigravity; `%TEMP%\fastsh-out-*.txt` spill if exceeded) |
| `session` | Background servers, watchers, REPLs | `action` (`start\|read\|write\|kill\|list`), `id?`, `cmd?`, `cwd?`, `input?` (overlapped non-blocking write with stall timeout & desync guard), `wait_for?` (CRLF/multiline regex with 16 KiB window, pre-write marker exclusion, FIFO consumer serialization, or `port:<N>`) |

- **Batch independent work in 1 call** (`run_batch` with top-level `cwd` + `cmds`); keep `8,800 B` cap.
- **Long calls report progress:** `run` and `run_batch` send `notifications/progress` every 15 s when the request includes a `progressToken`, so clients with idle timeouts keep waiting.
- **A call that would outlast Antigravity's 180 s limit becomes a session:** after 175 s the answer starts with `NOT FINISHED`, holds the output so far and names a session id. The same process goes on: `session read` with `wait_for: "@exit"` delivers the rest. Batch jobs that had not started are listed and stay unstarted. `FASTSH_ANTIGRAVITY_CALL_LIMIT_MS` changes the limit, `0` turns this off (`src/handover.rs`).
- **Prefer zero-spawn built-ins over `python -c`:** `rg --counts`, `rg -M`, `rg --type-add`, `rg -x` / `grep -x --include --exclude --exclude-dir`, `rg -E cp932`, `rg -N -I`, `fd -H --no-ignore -t f --changed-within`, `find -size -newermt`, `fd ... | xargs wc -l | grep -v ' total$' | sort -rn`, `sort -V`, `outline --match 'fn run_' src` (incl. Ruby), `slice a:1-5,20-40 b:20-90`, `awk` (`getline`/`close`/`print >`/`printf >`), `jq` (`del`/`@tsv`/`map_values`), `sed`, `iconv`, `diff`, `sha256sum`, `compact`, `which`, heredocs (`<<EOF`, `<<'EOF'`, `<<-EOF`) and herestrings (`<<<`).
- **Two-step `fetch`:** `fetch <url>` (returns full body when it already fits; otherwise `L...` structural map with 1-hour cache + `ETag` `304`), then `--query`, `--section` (incl. `text/plain` READMEs), `--find`, or `--lines A-B` (< 10 ms; `--fresh` bypasses cache). Use `fetch` for plain HTTP GETs (keep `curl` for POST, custom headers, auth, or binary downloads).
- **Fallback, quoting & GUI apps:** A script the evaluator cannot run goes whole to Git Bash, PowerShell or cmd before its first command (never under `--root`, where it is refused). If `fastsh` still returns `shell parse error` or `unsupported flag`, use the native shell or bypass built-ins via `FASTSH_NO_BUILTIN=awk,jq` (ignored under `--root`). Use POSIX single quotes (`'...'`) to pass raw literal arguments (`'C:\dir path\'`, `'func\('`) byte-exact to external Windows binaries. Because `run` reaps Job Object children on exit, launch persistent desktop GUI apps via native `Start-Process`.

---

## 2. Source Architecture (`x86_64-pc-windows-msvc`, `+crt-static`)

| Path | Responsibility |
| --- | --- |
| `build.rs` + `assets/fastsh.ico` | Zero-crate Win32 `.res` icon embedding for `fastsh.exe` |
| `src/main.rs` | Clap CLI + `rmcp` stdio MCP server (`run`, `run_batch`, `session` with `_meta.anthropic/alwaysLoad` + `2026-07-28` `clientInfo`) |
| `src/shell/` | `deno_task_shell` POSIX execution (`exec`, `batch`, `fs_ops`, `search`, `text_ops`, `fence`, `preprocess`), Windows paths, `--root` fence, DAG `run_batch` |
| `src/builtins_text.rs`, `src/builtins_code.rs`, `src/printf.rs`, `src/diff.rs`, `src/encoding.rs`, `src/hash_ops.rs` | `awk`, `printf`, `xargs`, `jq`, `outline` (incl. C#/Java/Kotlin/Markdown), `slice`, Myers `diff`, `iconv` & `rg -E`/`sed -i` transcoding, native Windows CNG `md5sum`/`sha*sum`, `fold`, `compact` |
| `src/runner_win.rs` | Isolated `CreateProcessW`, Job Objects, 150 ms orphan-pipe close, `NTFS`/`ReFS` check |
| `src/workspace_cache.rs` | 64 MB LRU cache + overlapped `ReadDirectoryChangesW` watcher (`FASTSH_NO_CACHE=1` disables) |
| `src/session.rs` | Background `SessionManager` + `fastsh doctor` |
| `src/handover.rs` | Turns a `run`/`run_batch` command that is still running at the host's call limit into a session |
| `src/web.rs`, `src/digest.rs`, `src/output.rs`, `src/update.rs` | SChannel HTTPS `fetch` (route-first proxy/WinINET + SSRF guard), `websearch`, `smart_digest`, UTF-8 byte capping & spills, explicit SHA-256-verified `fastsh update [--check]` |
| `src/atomic_fs.rs` | Shared fenced atomic file writer (`SafeAtomicFile` / `write_atomic_safe`) with transient Windows lock retry |
| `src/agents.rs` | Canonical `AgentSpec` registry for all 24 supported coding agents |
| `src/install.rs` | `AgentSpec`-driven 24-agent installer/uninstaller (`--only`, MSIX physical-exe resolution, span-preserving JSONC, Codex/Grok TOML, Hermes/DSH/Strata YAML, Crush `crushrc`), Win32 Start Menu `.lnk`, MCP-gated `--with-rules` & `PreToolUse` hooks/guards |
| `src/metrics.rs`, `src/ui.rs`, `src/ui.html` | Privacy-safe `metrics.jsonl` (`FASTSH_NO_METRICS=1`, known-verb allowlist, wrapper/preamble-aware attribution, one price table `MODEL_PRICES` for the dollar estimate in the window and in `fastsh stats`, structured alert params), loopback `127.0.0.1` server + CSRF/framing guards, behavioral dashboard |

---

## 3. Checks & Engineering Invariants

```powershell
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
.\target\release\fastsh.exe doctor
```

For search changes, compare release builds with `python -X utf8 scripts/bench_search.py BASE_EXE CANDIDATE_EXE`. See `BENCHMARKS.md` for the PR workload and the smaller `--quick` run.

1. **Keep strictly 3 MCP tools** (`run`, `run_batch`, `session`) with **0** `anyOf`/`oneOf` and `_meta: {"anthropic/alwaysLoad": true}` (`mcp_schema_has_zero_anyof_and_keeps_three_tools` + CI live check).
2. **Route all built-in paths through `--root`:** `ctx.resolve_path(..., PathAccess::Read | Write | Unlink)`. Note that `--root` / `FASTSH_ROOT` is a built-in FS fence + `cwd` guardrail (not an OS process/network sandbox for spawned external binaries), and `fetch` enforces `LoopbackOnly` (+ optional `FASTSH_SSRF_ALLOW_CIDRS`) on direct `fetch` vs `Strict` (blocking loopback + IMDS/RFC1918) on cross-origin redirects and `websearch --fetch`, using route-first proxy/WinINET resolution.
3. **Invalidate `workspace_cache::global()`** on every file-mutating built-in.
4. **Never exceed UTF-8 `max_output_bytes`** or split mid-character / leave unclosed code fences.
5. **Stay dependency-lean & Windows-native:** Use `windows-sys`, Windows SChannel TLS (no OpenSSL/Perl/C toolchains), and zero PII/personal paths/unreleased model names in tests or docs.
6. **Never block the `LocalSet` thread in built-ins:** Built-in commands must never perform synchronous pipe I/O (`stdout`/`stderr`/`stdin`) or filesystem/PATH I/O directly on the single-threaded `LocalSet` executor; route pipe writes through `write_pipes_async` or offload execution + I/O into `tokio::task::spawn_blocking`.
