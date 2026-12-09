# AI Agent Setup Guide

`fastsh install --with-rules` sets up the binary, MCP server configs, usage rules, `PreToolUse` enforcement hooks, and a Windows Start Menu shortcut in one step.

---

## 1. Auto-Install & Uninstall

```powershell
# Preview detected agents, config paths, and Start Menu shortcut without editing disk
.\fastsh-windows-x86_64.exe install --dry-run

# Install to %LOCALAPPDATA%\fastsh\fastsh.exe, add Start Menu shortcut, patch MCP configs (.fastsh.bak backups), and enable rules + hooks
.\fastsh-windows-x86_64.exe install --with-rules

# Optional variants: rules without PreToolUse hooks, only specific agents, or built-ins fenced to one repo
.\fastsh-windows-x86_64.exe install --with-rules --no-hooks
.\fastsh-windows-x86_64.exe install --only claude-code,devin --with-rules
.\fastsh-windows-x86_64.exe install --root C:\my\repo --with-rules
```

Restart your client (or reload MCP servers), then run `fastsh doctor`.

- **Enforced by `--with-rules`:** Writes task-based usage rules for Antigravity (`trigger: always_on`), Claude Code, Codex CLI, ZCode, DSH, Grok, Hermes (`SOUL.md`), OpenCode, Oh-My-Pi, and Pi, plus `PreToolUse` hooks/guards (`hooks.json`, `settings.json`, `.zcode/cli/config.json`, `fastsh-guard.mjs` + `cordis.patch.yml` for DSH, or `extensions/fastsh-guard.ts` for Oh-My-Pi/Pi) calling `fastsh hook <antigravity|claude-code|zcode>` (or in-process guards for DSH/Oh-My-Pi/Pi) to prevent accidental PowerShell/Bash fallbacks. Rules and hooks are installed only when `fastsh` MCP is detected and configured for that host (`# allow-shell` guidance is emitted only when hooks are enabled), and hooks fail open (`ask` / `{}`) if `fastsh` MCP is unconfigured, on missing binary, daemons, `FASTSH_DISABLE_HOOK=1`, or commands containing `# allow-shell`.
- **Clean uninstall:** Removes `fastsh` MCP entries, installed rules, `fastsh` hook entries, and the Start Menu shortcut (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\fastsh.lnk`):
  ```powershell
  fastsh uninstall
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\fastsh"
  ```

---

## 2. Universal Drop-In Agent Rule

Paste into rules/instructions for Cursor, Windsurf, Codex CLI, Claude Desktop, or Muse so the model uses `run_batch` and zero-spawn built-ins immediately:

```markdown
# Prefer `fastsh` MCP for Local Commands, Parallel Batches & Web Docs

- Default to `fastsh` MCP (`run`, `run_batch`, `session`) over PowerShell/Bash for searches, file counts, log/JSON inspection, multi-step checks, and web docs.
- Batch independent commands in `run_batch` with top-level `cwd` + `cmds: [...]` (or `jobs: [{id, cmd, after: ["prev"]}]` via `$OUT_prev` / `$FILE_prev`). Keep the default `8,800 B` cap unless you need more.
- Use zero-spawn built-ins instead of `python -c`: `rg` (`--counts`, `-N -I`), `fd -H --no-ignore -t f`, `fd ... | xargs wc -l | grep -v ' total$' | sort -rn`, `outline`, `slice file:A-B`, `awk`, `jq`, `sed`, `diff`, `stat`, `du`, `compact`.
- Keep payloads under context budgets: pass `compact: true` for builds/tests/logs/diffs, set explicit `max_output_bytes` (e.g. `4000`–`8000`) on large reads, and narrow reads with `outline --match`, `slice file:a-b`, or `rg --counts`.
- Read web pages in 2 steps: `fetch <url>` for the `L...` map (1-hour cache), then `--query`, `--section`, `--find`, or `--lines A-B` (< 10 ms; `--fresh` bypasses cache).
- Run servers/watchers via `session(action="start", cmd="...", wait_for="READY"|"port:3000")`, then `read`, `write`, `kill`.
- If `fastsh` returns `shell parse error` or `unsupported flag`, fall back immediately to the native shell or bypass a specific built-in with `FASTSH_NO_BUILTIN=<tool>`.
```

---

## 3. Manual Config Locations

Print `<FASTSH_EXE>` first (`$env:LOCALAPPDATA\fastsh\fastsh.exe` — clients do not expand `%LOCALAPPDATA%` inside JSON/TOML):

| Client | MCP Config | Rule Placement |
| --- | --- | --- |
| **Antigravity** | `%USERPROFILE%\.gemini\config\mcp_config.json` / `.gemini\antigravity\mcp_config.json` | `%USERPROFILE%\.gemini\config\rules\fastsh.md` *(plus `antigravity\global_workflows\fastsh.md` when IDE dir exists)* |
| **Claude Code** | `%USERPROFILE%\.claude.json` (`claude mcp add fastsh -- "<FASTSH_EXE>" mcp`) | `%USERPROFILE%\.claude\rules\fastsh.md` or `CLAUDE.md` (`CLAUDE_CONFIG_DIR` moves all of these) |
| **Claude Desktop** | `%APPDATA%\Claude\claude_desktop_config.json` | Project / Custom Instructions |
| **Cursor** | `%USERPROFILE%\.cursor\mcp.json` or `.cursor/mcp.json` | `.cursor/rules/fastsh.mdc` or `AGENTS.md` |
| **Devin** | `%APPDATA%\devin\mcp_config.json` *(Desktop & Devin - Next)* | Project / Custom Instructions |
| **Windsurf** | `%USERPROFILE%\.codeium\windsurf\mcp_config.json` | `.windsurfrules` or `AGENTS.md` |
| **Codex CLI** | `%USERPROFILE%\.codex\config.toml` *(TOML below)* | `%USERPROFILE%\.codex\AGENTS.md` *(written by `--with-rules`)* or workspace `AGENTS.md` |
| **ZCode** | `%USERPROFILE%\.zcode\cli\config.json` *(ZCode JSON below)* | `%USERPROFILE%\.zcode\AGENTS.md` |
| **DSH** | `%USERPROFILE%\.dsh\profiles\{web,tui,headless}\cordis.patch.yml` *(Cordis YAML below)* | `%USERPROFILE%\.dsh\AGENTS.md` |
| **Grok** | `%USERPROFILE%\.grok\config.toml` *(TOML below)* | `%USERPROFILE%\.grok\AGENTS.md` |
| **Hermes** | `%HERMES_HOME%\config.yaml` *(default `%LOCALAPPDATA%\hermes\config.yaml`; YAML below)* | `%HERMES_HOME%\SOUL.md` |
| **OpenCode** | `%XDG_CONFIG_HOME%\opencode\opencode.json` or `opencode.jsonc` *(default `%USERPROFILE%\.config\opencode\...`; JSON below)* | `%XDG_CONFIG_HOME%\opencode\AGENTS.md` |
| **Muse** | `%XDG_CONFIG_HOME%\muse\settings.json` *(default `%USERPROFILE%\.config\muse\settings.json`; typed `stdio` + `schema_version: 1`)* | Project / Custom Instructions |
| **Oh-My-Pi** | `%USERPROFILE%\.omp\agent\mcp.json` *(or `profiles\<OMP_PROFILE>\agent\mcp.json`; standard JSON shape below)* | `%USERPROFILE%\.omp\agent\AGENTS.md` |
| **Pi** | `%PI_CODING_AGENT_DIR%\mcp.json` *(default `%USERPROFILE%\.pi\agent\mcp.json`; standard JSON shape below)* | `%PI_CODING_AGENT_DIR%\AGENTS.md` |

Standard JSON clients (`Antigravity`, `Claude Code`, `Claude Desktop`, `Cursor`, `Devin`, `Windsurf`, `Oh-My-Pi`, `Pi`; add `"--root", "C:\\my\\repo"` to `args` to fence built-ins):

```json
{
  "mcpServers": {
    "fastsh": { "command": "<FASTSH_EXE>", "args": ["mcp"] }
  }
}
```

Muse (`%XDG_CONFIG_HOME%\muse\settings.json`):

```json
{
  "schema_version": 1,
  "mcpServers": {
    "fastsh": { "type": "stdio", "command": "<FASTSH_EXE>", "args": ["mcp"], "enabled": true }
  }
}
```

OpenCode (`%XDG_CONFIG_HOME%\opencode\opencode.json` / `opencode.jsonc`):

```json
{
  "mcp": {
    "servers": {
      "fastsh": { "type": "local", "command": ["<FASTSH_EXE>", "mcp"] }
    }
  }
}
```

Codex CLI (`~/.codex/config.toml`) & Grok (`~/.grok/config.toml`):

```toml
[mcp_servers.fastsh]
command = '<FASTSH_EXE>'
args = ['mcp']
```

Hermes (`%HERMES_HOME%\config.yaml`):

```yaml
mcp_servers:
  fastsh:
    command: '<FASTSH_EXE>'
    args: ['mcp']
```

ZCode (`~/.zcode/cli/config.json`):

```json
{
  "mcp": {
    "servers": {
      "fastsh": { "type": "stdio", "command": "<FASTSH_EXE>", "args": ["mcp"], "enabled": true }
    }
  }
}
```

DSH (`~/.dsh/profiles/web/cordis.patch.yml`):

```yaml
- insert:
    - id: mcp-fastsh
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: fastsh
        transport: stdio
        command: '<FASTSH_EXE>'
        args:
          - 'mcp'
```

---

## 4. Environment Overrides

| Env Var | Purpose | Example |
| --- | --- | --- |
| `FASTSH_ROOT` | Workspace root fence for built-in FS ops + `cwd` (same as `--root`; not an OS sandbox) | `C:\my\repo` |
| `FASTSH_NO_BUILTIN` | Bypass named built-ins (`awk,jq`) or all (`1`/`*`) to external `PATH` binaries | `awk,jq` |
| `FASTSH_MAX_OUTPUT_BYTES` | Override caps (`16384` `run` / `8800` `run_batch`, `0` disables) | `12000` |
| `FASTSH_FALLBACK_ENCODING` | Fallback encoding for non-UTF-8 files (`rg` / `iconv`, e.g. `cp932`, `utf-16le`) | `cp932` |
| `FASTSH_NO_CACHE` | Disable the 64 MB RAM workspace cache (`1`/`true`/`yes`) | `1` |
| `FASTSH_QUIET` | Suppress interactive CLI `fastsh run` timing footnote on stderr (`1`/`true`/`yes`; pipes/redirects are always clean) | `1` |
| `FASTSH_NO_METRICS` | Disable `%LOCALAPPDATA%\fastsh\metrics.jsonl` recording (any value except `0`/`false`/`no`/`off`) | `1` |
| `FASTSH_METRICS_PATH` | Override local telemetry ledger path | `C:\path\to\metrics.jsonl` |
| `FASTSH_LOCALES_DIR` | Override custom `fastsh ui` JSON locale pack directory (default `%LOCALAPPDATA%\fastsh\locales`) | `C:\path\to\locales` |
| `FASTSH_NO_DOUBLE_CLICK_UI` | Disable 0-arg Explorer double-click `fastsh ui` launch (`1`/`true`/`yes`/`on`) | `1` |
| `FASTSH_DISABLE_HOOK` | Bypass `fastsh hook` / guard enforcement (any value except `0`/`false`/`no`/`off`; or use `# allow-shell`) | `1` |
| `CODEX_HOME` | Override Codex CLI config & `AGENTS.md` directory (supports `~`; default `%USERPROFILE%\.codex`) | `~/.codex` |
| `CLAUDE_CONFIG_DIR` | Override Claude Code config directory for `.claude.json`, `rules\fastsh.md`, and `settings.json` (supports `~`; default `.claude.json` in `%USERPROFILE%`, rules & settings in `%USERPROFILE%\.claude`) | `D:\claude-config` |
| `HERMES_HOME` | Override Hermes agent config directory (supports `~`; default `%LOCALAPPDATA%\hermes`) | `~/.hermes` |
| `XDG_CONFIG_HOME` | Override XDG config root for OpenCode & Muse (supports `~`; default `%USERPROFILE%\.config`) | `~/.config` |
| `PI_CODING_AGENT_DIR` | Override Pi agent config directory (supports `~`; default `%USERPROFILE%\.pi\agent`) | `~/.pi/agent` |
| `PI_CONFIG_DIR` / `OMP_PROFILE` | Override Oh-My-Pi root dir name (default `.omp`) and active profile (`~/.omp/profiles/<name>/agent`) | `work` |
| `BRAVE_API_KEY` / `TAVILY_API_KEY` / `EXA_API_KEY` / `SEARXNG_URL` / `KEENABLE_API_KEY` | Enable `websearch` (first configured wins, in that order; Keenable is last) | `your-api-key` |
| `KEENABLE_KEYLESS` | Explicit opt-in (`1`/`true`) for Keenable's keyless `/v1/search/public` when no key above is set (never a fallback; default Keenable data policy logs queries/results: <https://docs.keenable.ai/data-privacy>) | `1` |

---

## 5. Security Boundaries (`--root`, `fetch` SSRF Policy & Opt-Outs)

1. **`--root` / `FASTSH_ROOT` is a built-in FS fence + `cwd` guardrail, NOT an OS sandbox:**
   - Covers `fastsh` built-in reads, writes, unlinks, shell redirects, globs, recursive `cp`/`rm`, `fetch -o`, and `cwd` (canonicalizing symlinks and NTFS junctions eagerly).
   - External binaries (`git`, `cargo`, `node`, `python`, `powershell`, etc.) still execute under your normal Windows user token with normal process and network access. Do not expose `fastsh mcp` to untrusted prompts or repositories without OS-level isolation (VM, container, or Windows Sandbox).
2. **`fetch` SSRF policy (`LoopbackOnly` vs `Strict`):**
   - **Direct `fetch` (initial hop):** Enforces `LoopbackOnly`, allowing `127.0.0.1`, `localhost`, and `[::1]` so agents can inspect local dev servers while blocking cloud IMDS (`169.254.169.254`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), link-local, multicast/reserved IPv4 & IPv6 (`::ffff:0:0/96`, NAT64, Teredo, 6to4, ULA, site-local), `.local`/`.internal`/`metadata*` hostnames, and DNS failures (fail-closed in `SsrfSafeResolver`).
   - **Cross-origin redirects & `websearch --fetch`:** Enforce `Strict` mode, blocking loopback (`127.0.0.1`, `localhost`, `[::1]`) as well as all private/IMDS/reserved ranges above.
3. **Built-in opt-outs (`FASTSH_NO_BUILTIN`):**
   - Set `FASTSH_NO_BUILTIN=awk,jq` (comma-separated) or `FASTSH_NO_BUILTIN=1` / `*` to bypass built-in interception and run external `PATH` executables directly when a command requires full GNU/external behavior.
