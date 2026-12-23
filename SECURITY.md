# Security Policy & Threat Model

`fastsh` is a local developer command runner and MCP server for Windows 10/11 (`x86_64-pc-windows-msvc`). Fixes apply to the latest release on `main`.

---

## What `fastsh` Protects

| Control | Scope | Source |
| --- | --- | --- |
| **Zero telemetry** | Zero external analytics or background update pings; outbound requests run only on explicit `fetch`, `websearch`, or user-invoked `fastsh update [--check]`. | `src/web.rs`, `src/update.rs` |
| **Local-only UI & metrics** | `metrics.jsonl` stores only counts, sanitized leaf names, and command verbs (`FASTSH_NO_METRICS=1` disables). `fastsh ui` binds `127.0.0.1` with `Host` and per-session `X-Fastsh-Token` CSRF guards. | `src/metrics.rs`, `src/ui.rs` |
| **`--root` / `FASTSH_ROOT` fence** | Step-by-step canonicalization resolves symlinks and NTFS junctions eagerly so `..` cannot escape, and rejects Win32 trailing-dot/space aliasing before canonicalization. Blocks out-of-root `cwd`, `cd`, redirects, uppercase aliases, reads, writes, unlinks, and `fetch -o`. | `src/shell/` |
| **SSRF & proxy guard** | Route-first per-hop proxy/WinINET resolution (`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` + Windows WinINET system proxy) with `LoopbackOnly` on direct `fetch`, `Strict` on cross-origin redirects (max 5 hops) and `websearch --fetch`, and explicit user-only `FASTSH_SSRF_ALLOW_CIDRS` opt-in. Blocks non-HTTP(S) schemes, IMDS/RFC1918/CGNAT/link-local/benchmarking (`2001:2::/48`), `.local`/`.internal` hosts, and fail-closed DNS errors. | `src/web.rs` |
| **Verified self-update** | `fastsh update [--check]` is strictly user-invoked (never automatic), pins HTTPS GitHub release hosts, verifies the downloaded binary against `SHA256SUMS.txt` using Windows CNG before atomically replacing the executable, and refuses dev/Scoop/winget paths. | `src/update.rs`, `src/hash_ops.rs` |
| **Process isolation & cleanup** | External processes spawn via `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` inside a Win32 Job Object (`KILL_ON_JOB_CLOSE`); child pipe holders close after 150 ms. | `src/runner_win.rs` |
| **Bounded output & web reads** | Caps text downloads at `2 MiB` and `-o` binaries at `50 MiB`, detects NUL bytes in the first 8 KB, and strips ANSI/OSC escapes before returning output. | `src/web.rs`, `src/output.rs` |
| **Safe config patching** | `fastsh install` writes `.fastsh.bak` backups, preserves JSONC comments and existing servers/hooks. `fastsh hook` only denies accidental `run_command`/`Bash`/`PowerShell` fallbacks, rejects PowerShell smuggling tokens, and fails open (`ask` / `{}`). | `src/install.rs` |

---

## Explicit Boundaries (Not an OS Sandbox)

1. **`--root` is not an OS sandbox:** External binaries (`python`, `node`, `git`, `cargo`, `powershell`) run under your normal Windows user token. Do not expose `fastsh mcp` to untrusted callers or repositories without OS isolation (VM, container, or Windows Sandbox). As in `cmd.exe`, a program name that is neither a built-in nor on `PATH` can run from the current folder (`gradlew`, `mvnw`), so do not run commands inside a folder you do not trust.
2. **SSRF exceptions & proxy trust boundary:** Direct `fetch` enforces `LoopbackOnly` (`127.0.0.1`, `localhost`, `[::1]`) so agents can inspect local dev servers while blocking private/IMDS ranges; `FASTSH_SSRF_ALLOW_CIDRS`, read only from the environment fastsh was started with, lets users allow their own intranet ranges for `fetch`, its redirects and `websearch --fetch`. The addresses that hand out cloud credentials (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`) stay blocked unless listed one by one. When a corporate proxy (`HTTPS_PROXY`/`HTTP_PROXY` or Windows WinINET proxy) routes a hop, `fastsh` trusts the configured proxy for target egress (excluding `NO_PROXY` / `<local>`). `SEARXNG_URL` permits user-configured local URLs. A proxy or `SEARXNG_URL` that only a command sets (`HTTP_PROXY=... fetch ...`) gets no such trust: it must be a public or loopback address. No TCP-level IP pinning is performed between DNS check and connect.
3. **Plaintext local files:** Cached web pages (`%LOCALAPPDATA%\fastsh\cache\web\`, 1-hour reuse TTL), `metrics.jsonl`, `ui-profile\`, and spill files (`%TEMP%\fastsh-out-*.txt`) persist on disk until deleted (pages fetched with a login in the address stay in memory only):
   ```powershell
   Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\fastsh\cache\web", "$env:LOCALAPPDATA\fastsh\ui-profile"
   Remove-Item -Force -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\fastsh\metrics.jsonl", "$env:TEMP\fastsh-out-*.txt"
   ```
4. **Search credentials:** `BRAVE_API_KEY`, `TAVILY_API_KEY`, `EXA_API_KEY`, `SEARXNG_URL`, and `KEENABLE_API_KEY` are sent only to the matching provider and never echoed. Keyless Keenable (`/v1/search/public`) runs only when `KEENABLE_KEYLESS=1` (or `true`) is explicitly set with no key above, sending queries to `api.keenable.ai` without a key.

---

## Verifying Releases & SmartScreen

Release binaries compile on GitHub Actions via [`.github/workflows/release.yml`](.github/workflows/release.yml) with `SHA256SUMS.txt`. Because they are not yet Authenticode-signed, SmartScreen may prompt once — verify the checksum or build locally with `--locked`:

```powershell
Get-FileHash .\fastsh-windows-x86_64.exe -Algorithm SHA256
# or build locally:
cargo test --locked; cargo build --release --locked
```

### Antivirus / Behavioral Heuristics (False Positives)

Static VirusTotal scans on release binaries are clean (`0/69` on `v1.1.0`), but some Windows behavioral monitors (such as Huorong Security reporting `ADV.Trojan.GenInjector`) can heuristically flag unsigned executables that launch child processes suspended (`CREATE_SUSPENDED`), attach them to a Win32 Job Object (`KILL_ON_JOB_CLOSE`), and inspect surviving child PIDs during cleanup (`src/runner_win.rs`). If your AV flags a release binary, verify its `SHA256SUMS.txt` digest or compile from source with `cargo build --release --locked`, and optionally submit the false positive to your AV vendor (e.g., the Huorong FP forum).

---

## Reporting a Vulnerability

Do **not** open a public issue for `--root`, SSRF, injection, or privilege bugs. Use GitHub's **Private Vulnerability Reporting** under the **Security** tab with `fastsh --version`, Windows build, and minimal repro steps (72-hour acknowledgment target).
