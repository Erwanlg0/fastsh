use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use serde_json::{json, Map, Value};

use crate::agents::{
    AgentHookKind, ConfigKindSpec, DetectMode, HomeBase, JsonServerShape, RuleFormat, AGENTS,
};

pub(crate) fn env_flag_str_enabled(v: &str) -> bool {
    let t = v.trim().to_ascii_lowercase();
    !t.is_empty() && !matches!(t.as_str(), "0" | "false" | "no" | "off")
}

pub(crate) fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| env_flag_str_enabled(&v))
}

fn atomic_write_text(path: &Path, content: &str) -> Result<(), String> {
    crate::atomic_fs::write_atomic_durable(path, content.as_bytes(), None, false)
        .map(|_| ())
        .map_err(|e| format!("write error: {e}"))
}

fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{FEFF}').unwrap_or(s)
}

#[derive(Debug, Clone)]
pub struct HomePaths {
    pub user_profile: PathBuf,
    pub appdata: PathBuf,
    pub local_appdata: PathBuf,
    pub xdg_config: PathBuf,
    pub hermes_home: PathBuf,
    /// Codex CLI directory: `CODEX_HOME` (with `~` expansion), else `%USERPROFILE%\.codex`.
    pub codex_home: PathBuf,
    /// Directory holding Claude Code's `.claude.json`: `CLAUDE_CONFIG_DIR` (with `~` expansion), else `%USERPROFILE%`.
    pub claude_json_dir: PathBuf,
    /// Claude Code config directory for `rules\` and `settings.json`: `CLAUDE_CONFIG_DIR`, else `%USERPROFILE%\.claude`.
    pub claude_config_dir: PathBuf,
    /// Pi agent directory: `PI_CODING_AGENT_DIR` (with `~` expansion), else `%USERPROFILE%\.pi\agent`.
    pub pi_agent_home: PathBuf,
    /// Oh-My-Pi agent directory: `PI_CONFIG_DIR` (default `.omp`) + optional `OMP_PROFILE` -> `.../agent`.
    pub omp_agent_home: PathBuf,
    /// Optional explicit DSH profile name (`DSH_PROFILE` or `--profile <name>`).
    pub dsh_profile: Option<String>,
}

fn validate_dsh_profile_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.ends_with('.')
        || trimmed.len() > 64
        || trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn dsh_profile_label(profile: &str) -> Cow<'static, str> {
    match profile.to_ascii_lowercase().as_str() {
        "web" => Cow::Borrowed("DSH"),
        "desktop" => Cow::Borrowed("DSH Desktop"),
        "tui" => Cow::Borrowed("DSH TUI"),
        "headless" => Cow::Borrowed("DSH Headless"),
        _ => Cow::Owned(format!("DSH ({profile})")),
    }
}

fn dsh_profile_rank(profile: &str) -> u8 {
    match profile.to_ascii_lowercase().as_str() {
        "desktop" => 0,
        "web" => 1,
        "tui" => 2,
        "headless" => 3,
        _ => 4,
    }
}

/// Discovers DSH profiles under `<user_profile>/.dsh/profiles/*`.
///
/// Precedence:
/// 1. Explicit `pinned_profile` (`--profile` or `DSH_PROFILE`) when `honor_pinned` is true.
/// 2. Every profile subdirectory containing `cordis.patch.yml` (sorted most-recently-modified first).
/// 3. Existing profile subdirectories without `cordis.patch.yml` yet (sorted most-recently-modified first).
/// 4. Fallback to `web` (`detected = dsh_dir.is_dir()`).
fn discover_dsh_profiles(
    dsh_profiles: &Path,
    dsh_dir: &Path,
    file_name: &str,
    pinned_profile: Option<&str>,
    honor_pinned: bool,
) -> Vec<(Cow<'static, str>, PathBuf, bool)> {
    if honor_pinned {
        if let Some(pinned) = pinned_profile.and_then(validate_dsh_profile_name) {
            let prof_dir = dsh_profiles.join(&pinned);
            let path = prof_dir.join(file_name);
            let detected = path.is_file() || prof_dir.is_dir() || dsh_dir.is_dir();
            return vec![(dsh_profile_label(&pinned), path, detected)];
        }
    }

    let mut with_cfg: Vec<(SystemTime, u8, String, PathBuf)> = Vec::new();
    let mut dirs_only: Vec<(SystemTime, u8, String, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(dsh_profiles) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let Some(raw_name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Some(profile) = validate_dsh_profile_name(&raw_name) else {
                continue;
            };
            let prof_dir = entry.path();
            let cfg_path = prof_dir.join(file_name);
            let rank = dsh_profile_rank(&profile);
            if cfg_path.is_file() {
                let mtime = fs::metadata(&cfg_path)
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                with_cfg.push((mtime, rank, profile, cfg_path));
            } else {
                let mtime = fs::metadata(&prof_dir)
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                dirs_only.push((mtime, rank, profile, cfg_path));
            }
        }
    }

    let sort_profiles = |rows: &mut Vec<(SystemTime, u8, String, PathBuf)>| {
        rows.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.to_ascii_lowercase().cmp(&b.2.to_ascii_lowercase()))
        });
    };

    if !with_cfg.is_empty() {
        sort_profiles(&mut with_cfg);
        return with_cfg
            .into_iter()
            .map(|(_, _, profile, path)| (dsh_profile_label(&profile), path, true))
            .collect();
    }
    if !dirs_only.is_empty() {
        sort_profiles(&mut dirs_only);
        return dirs_only
            .into_iter()
            .map(|(_, _, profile, path)| (dsh_profile_label(&profile), path, true))
            .collect();
    }

    let default_path = dsh_profiles.join("web").join(file_name);
    vec![(Cow::Borrowed("DSH"), default_path, dsh_dir.is_dir())]
}

fn resolve_omp_agent_home(
    user_profile: &Path,
    pi_config_dir: Option<&str>,
    omp_profile: Option<&str>,
) -> PathBuf {
    let config_dir = pi_config_dir
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && *s != "."
                && *s != ".."
                && !s.contains('/')
                && !s.contains('\\')
        })
        .unwrap_or(".omp");

    let valid_profile = omp_profile.map(str::trim).filter(|p| {
        if p.is_empty()
            || *p == "default"
            || *p == "."
            || *p == ".."
            || p.ends_with('.')
            || p.len() > 64
        {
            return false;
        }
        let mut chars = p.bytes();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return false;
        }
        chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    });

    let base = user_profile.join(config_dir);
    match valid_profile {
        Some(profile) => base.join("profiles").join(profile).join("agent"),
        None => base.join("agent"),
    }
}

fn resolve_codex_home(user_profile: &Path, codex_home_env: Option<&str>) -> PathBuf {
    codex_home_env
        .and_then(|v| expand_tilde_env(v, user_profile))
        .unwrap_or_else(|| user_profile.join(".codex"))
}

/// Returns `(claude_json_dir, claude_config_dir)`.
///
/// Claude Code keeps `.claude.json` in the user profile and `rules\` / `settings.json`
/// in `~\.claude` by default. When `CLAUDE_CONFIG_DIR` is set, all of them live in that directory.
fn resolve_claude_dirs(user_profile: &Path, claude_config_dir_env: Option<&str>) -> (PathBuf, PathBuf) {
    match claude_config_dir_env.and_then(|v| expand_tilde_env(v, user_profile)) {
        Some(dir) => (dir.clone(), dir),
        None => (user_profile.to_path_buf(), user_profile.join(".claude")),
    }
}

fn expand_tilde_env(raw: &str, user_profile: &Path) -> Option<PathBuf> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if t == "~" {
        return Some(user_profile.to_path_buf());
    }
    if let Some(rest) = t.strip_prefix("~/").or_else(|| t.strip_prefix("~\\")) {
        return Some(if rest.is_empty() {
            user_profile.to_path_buf()
        } else {
            user_profile.join(rest)
        });
    }
    Some(PathBuf::from(t))
}

impl HomePaths {
    pub fn from_env() -> Result<Self, String> {
        let user_profile = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .ok_or_else(|| "cannot determine USERPROFILE".to_string())?;
        let appdata = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Roaming"));
        let local_appdata = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Local"));
        let xdg_config = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .and_then(|v| expand_tilde_env(&v, &user_profile))
            .unwrap_or_else(|| user_profile.join(".config"));
        let hermes_home = std::env::var("HERMES_HOME")
            .ok()
            .and_then(|v| expand_tilde_env(&v, &user_profile))
            .unwrap_or_else(|| {
                #[cfg(windows)]
                {
                    local_appdata.join("hermes")
                }
                #[cfg(not(windows))]
                {
                    user_profile.join(".hermes")
                }
            });
        let codex_home_env = std::env::var("CODEX_HOME").ok();
        let codex_home = resolve_codex_home(&user_profile, codex_home_env.as_deref());
        let claude_config_dir_env = std::env::var("CLAUDE_CONFIG_DIR").ok();
        let (claude_json_dir, claude_config_dir) =
            resolve_claude_dirs(&user_profile, claude_config_dir_env.as_deref());
        let pi_agent_home = std::env::var("PI_CODING_AGENT_DIR")
            .ok()
            .and_then(|v| expand_tilde_env(&v, &user_profile))
            .unwrap_or_else(|| user_profile.join(".pi").join("agent"));
        let pi_config_dir = std::env::var("PI_CONFIG_DIR").ok();
        let omp_profile = std::env::var("OMP_PROFILE").ok();
        let omp_agent_home = resolve_omp_agent_home(
            &user_profile,
            pi_config_dir.as_deref(),
            omp_profile.as_deref(),
        );
        let dsh_profile = std::env::var("DSH_PROFILE")
            .ok()
            .and_then(|v| validate_dsh_profile_name(&v));
        Ok(Self {
            user_profile,
            appdata,
            local_appdata,
            xdg_config,
            hermes_home,
            codex_home,
            claude_json_dir,
            claude_config_dir,
            pi_agent_home,
            omp_agent_home,
            dsh_profile,
        })
    }

    fn resolve_base(&self, base: HomeBase) -> &Path {
        match base {
            HomeBase::UserProfile => &self.user_profile,
            HomeBase::AppData => &self.appdata,
            HomeBase::XdgConfig => &self.xdg_config,
            HomeBase::HermesHome => &self.hermes_home,
            HomeBase::CodexHome => &self.codex_home,
            HomeBase::ClaudeJsonDir => &self.claude_json_dir,
            HomeBase::ClaudeConfigDir => &self.claude_config_dir,
            HomeBase::PiAgentHome => &self.pi_agent_home,
            HomeBase::OmpAgentHome => &self.omp_agent_home,
        }
    }

    fn join_rel(&self, base: HomeBase, segs: &[&str]) -> PathBuf {
        let mut p = self.resolve_base(base).to_path_buf();
        for seg in segs {
            p.push(seg);
        }
        p
    }
}

#[derive(Debug, Clone)]
struct AgentTarget {
    id: &'static str,
    canonical_name: &'static str,
    name: Cow<'static, str>,
    default_preset: Option<&'static str>,
    config_path: PathBuf,
    detected: bool,
    kind: ConfigKindSpec,
}

fn resolve_config_file(dir: &Path, file_name: &str, preferred_alt: Option<&str>) -> PathBuf {
    if let Some(alt) = preferred_alt {
        let alt_path = dir.join(alt);
        if alt_path.is_file() {
            return alt_path;
        }
    }
    dir.join(file_name)
}

fn detect_targets(homes: &HomePaths) -> Vec<AgentTarget> {
    detect_targets_with_opts(homes, true)
}

fn detect_targets_with_opts(homes: &HomePaths, honor_pinned_profile: bool) -> Vec<AgentTarget> {
    let mut targets = Vec::new();

    for spec in AGENTS {
        let cfg = &spec.config;
        match cfg.detect_mode {
            DetectMode::AntigravityDual => {
                // Supports both App (~/.gemini/config/mcp_config.json) and IDE (~/.gemini/antigravity/mcp_config.json)
                let agy_cfg_dir = homes.join_rel(cfg.base, cfg.rel_dir);
                let agy_cfg_file = agy_cfg_dir.join(cfg.file_name);
                let agy_ide_dir = homes.user_profile.join(".gemini").join("antigravity");
                let agy_ide_file = agy_ide_dir.join(cfg.file_name);

                if agy_cfg_file.is_file() || (agy_cfg_dir.is_dir() && !agy_ide_dir.is_dir()) {
                    targets.push(AgentTarget {
                        id: spec.id,
                        canonical_name: spec.display_name,
                        name: Cow::Borrowed(cfg.label),
                        default_preset: spec.default_preset,
                        config_path: agy_cfg_file,
                        detected: true,
                        kind: cfg.kind,
                    });
                    if agy_ide_file.is_file() {
                        targets.push(AgentTarget {
                            id: spec.id,
                            canonical_name: spec.display_name,
                            name: Cow::Borrowed("Antigravity IDE"),
                            default_preset: spec.default_preset,
                            config_path: agy_ide_file,
                            detected: true,
                            kind: cfg.kind,
                        });
                    }
                } else {
                    targets.push(AgentTarget {
                        id: spec.id,
                        canonical_name: spec.display_name,
                        name: Cow::Borrowed(cfg.label),
                        default_preset: spec.default_preset,
                        config_path: agy_ide_file.clone(),
                        detected: agy_ide_file.is_file() || agy_ide_dir.is_dir(),
                        kind: cfg.kind,
                    });
                }
            }
            DetectMode::DshProfiles => {
                let dsh_profiles = homes.join_rel(cfg.base, cfg.rel_dir);
                let dsh_dir = dsh_profiles.parent().unwrap_or(&homes.user_profile);
                for (name, path, detected) in discover_dsh_profiles(
                    &dsh_profiles,
                    dsh_dir,
                    cfg.file_name,
                    homes.dsh_profile.as_deref(),
                    honor_pinned_profile,
                ) {
                    targets.push(AgentTarget {
                        id: spec.id,
                        canonical_name: spec.display_name,
                        name,
                        default_preset: spec.default_preset,
                        config_path: path,
                        detected,
                        kind: cfg.kind,
                    });
                }
            }
            DetectMode::FileOnly => {
                let cfg_dir = homes.join_rel(cfg.base, cfg.rel_dir);
                let cfg_path = resolve_config_file(&cfg_dir, cfg.file_name, cfg.preferred_alt_file_name);
                targets.push(AgentTarget {
                    id: spec.id,
                    canonical_name: spec.display_name,
                    name: Cow::Borrowed(cfg.label),
                    default_preset: spec.default_preset,
                    detected: cfg_path.is_file(),
                    config_path: cfg_path,
                    kind: cfg.kind,
                });
            }
            DetectMode::FileOrDir => {
                let cfg_dir = homes.join_rel(cfg.base, cfg.rel_dir);
                let detect_dir = cfg
                    .detect_rel_dir
                    .map(|segs| homes.join_rel(cfg.base, segs))
                    .unwrap_or_else(|| cfg_dir.clone());
                let cfg_path = resolve_config_file(&cfg_dir, cfg.file_name, cfg.preferred_alt_file_name);
                targets.push(AgentTarget {
                    id: spec.id,
                    canonical_name: spec.display_name,
                    name: Cow::Borrowed(cfg.label),
                    default_preset: spec.default_preset,
                    detected: cfg_path.is_file() || detect_dir.is_dir(),
                    config_path: cfg_path,
                    kind: cfg.kind,
                });
            }
        }
    }

    targets
}

fn render_rule_content(
    always_on_frontmatter: bool,
    mcp_prefixed: bool,
    include_allow_shell: bool,
) -> String {
    let mut out = String::new();
    if always_on_frontmatter {
        out.push_str(
            "---\ntrigger: always_on\ndescription: \"Task-based Windows command, search, and web doc routing via fastsh MCP.\"\n---\n\n",
        );
    }
    let (tools_list, batch_name, session_name, native_list) = if mcp_prefixed {
        (
            "`mcp__fastsh__run`, `mcp__fastsh__run_batch`, `mcp__fastsh__session`",
            "`mcp__fastsh__run_batch`",
            "`mcp__fastsh__session(action=\"start\", wait_for=\"READY\"|\"port:3000\")`",
            "built-in `bash`/`powershell`/`pwsh`",
        )
    } else if always_on_frontmatter {
        (
            "`call_mcp_tool` with `ServerName: \"fastsh\"` and `ToolName: \"run\" | \"run_batch\" | \"session\"`",
            "`call_mcp_tool(ServerName=\"fastsh\", ToolName=\"run_batch\")`",
            "`call_mcp_tool(ServerName=\"fastsh\", ToolName=\"session\", Arguments={action:\"start\", wait_for:\"READY\"|\"port:3000\"})`",
            "PowerShell (`run_command`)",
        )
    } else {
        (
            "`run`, `run_batch`, `session`",
            "`fastsh/run_batch`",
            "`session(action=\"start\", wait_for=\"READY\"|\"port:3000\")`",
            "PowerShell or Bash",
        )
    };
    out.push_str("# fastsh Usage (Windows)\n");
    out.push_str(&format!(
        "- Use `fastsh` MCP ({tools_list}) instead of {native_list} for local code/file searches, log/JSON inspection, multi-step checks, git/build/test runs, and web fetches.\n"
    ));
    out.push_str(&format!(
        "- Batch independent lookups in 1 call with {batch_name} (`cwd` + `cmds: [...]`), or chain dependent steps via `jobs: [{{id, cmd, after: [\"prev\"]}}]` (`$OUT_prev` / `$FILE_prev`).\n"
    ));
    out.push_str(
        "- Built-ins (0ms spawn, 64 MB cached): `rg --counts -F -e pat1 -e pat2`, `fd -e py . | xargs wc -l | grep -v ' total$' | sort -rn | head -n 5`, `awk`, `jq`, `cut`, `tr`, `outline`, `slice file:a-b`, `diff`.\n",
    );
    out.push_str(
        "- Web docs: `fetch <url>` then drill from 1h cache via `--query`, `--find`, `--section`, or `--lines A-B`.\n",
    );
    out.push_str(
        "- Keep payloads under context budgets: pass `compact: true` for builds/tests/logs/diffs, set explicit `max_output_bytes` (e.g. `4000`–`8000`) on large reads, and narrow reads with `outline --match`, `slice file:a-b`, or `rg --counts`.\n",
    );
    out.push_str(&format!(
        "- Background servers/REPLs: {session_name}, then `read`, `write`, `kill`.\n"
    ));
    out.push_str(
        "- If `fastsh` reports `shell parse error` or `unsupported flag`, fall back immediately to the native shell or bypass a shadowed built-in with `FASTSH_NO_BUILTIN=<tool>`.\n",
    );
    if always_on_frontmatter {
        out.push_str(
            "- Antigravity subagents and `/swarm` workers: enable MCP via `define_subagent(..., EnableMCPTools: true)` or `TypeName: \"self\"`, and invoke `call_mcp_tool` (`ServerName: \"fastsh\"`). If a subagent or worker has no MCP tools, run `fastsh run \"<cmd>\"` (or `& \"$env:LOCALAPPDATA\\fastsh\\fastsh.exe\" run \"<cmd>\"`) instead of writing raw PowerShell.\n",
        );
    }
    if include_allow_shell {
        out.push_str(
            "- Include `# allow-shell` only when an interactive TTY, host-only shell environment variable, or immediate native-shell fallback is required while enforcement hooks are active.\n",
        );
    }
    out
}

const RULE_BLOCK_START: &str = "<!-- fastsh:start -->";
const RULE_BLOCK_END: &str = "<!-- fastsh:end -->";
const DSH_MCP_START: &str = "# fastsh:start";
const DSH_MCP_END: &str = "# fastsh:end";
const DSH_HOOK_START: &str = "# fastsh-hook:start";
const DSH_HOOK_END: &str = "# fastsh-hook:end";

const MANAGED_JS_MARKER: &str = "// Managed by fastsh";

const DSH_GUARD_JS: &str = r#"// Managed by fastsh (`fastsh install --with-rules`). Remove with `fastsh uninstall`.
export const name = 'fastsh-guard';
export const inject = ['tools'];

function envFlagEnabled(name) {
  const v = (process.env[name] ?? '').trim().toLowerCase();
  return Boolean(v && v !== '0' && v !== 'false' && v !== 'no' && v !== 'off');
}

export function apply(ctx) {
  ctx.tools.guard((exec) => {
    if (envFlagEnabled('FASTSH_DISABLE_HOOK')) return undefined;
    const toolName = exec?.name;
    if (toolName !== 'bash' && toolName !== 'powershell' && toolName !== 'pwsh') return undefined;
    if (!ctx.tools.get('mcp__fastsh__run', exec?.agent)) return undefined;
    const args = exec?.arguments && typeof exec.arguments === 'object' ? exec.arguments : {};
    if (args.run_in_background || args.runInBackground) return undefined;
    const cmd = String(args.command ?? args.cmd ?? '').trim();
    if (!cmd) return undefined;
    const low = cmd.toLowerCase();
    if (
      low.includes('# allow-shell') ||
      low.includes('fastsh_allow_shell') ||
      low.includes('fastsh.exe') ||
      low.includes('fastsh-windows') ||
      low.includes('fastsh install') ||
      low.includes('fastsh uninstall')
    ) {
      return undefined;
    }
    return 'Blocked by fastsh guard: use fastsh MCP (`mcp__fastsh__run`, `mcp__fastsh__run_batch`, or `mcp__fastsh__session`) instead of built-in `bash`/`powershell`/`pwsh`. Include `# allow-shell` only if an interactive TTY or host-only shell env is strictly required.';
  });
}
"#;

const PI_GUARD_TS: &str = r##"// Managed by fastsh (`fastsh install --with-rules`). Remove with `fastsh uninstall`.
type PiApi = {
  on(event: "tool_call", handler: (event: { toolName?: string; input?: Record<string, unknown> }) => unknown): void;
  getActiveTools?: () => string[];
  getAllTools?: () => Array<{ name: string }>;
};

const SHELL_TOOLS = ["bash", "powershell", "pwsh"];
const ALLOW_TOKENS = [
  "# allow-shell",
  "fastsh_allow_shell",
  "fastsh.exe",
  "fastsh-windows",
  "fastsh install",
  "fastsh uninstall",
];

function envFlagEnabled(name: string): boolean {
  const v = (process.env[name] ?? "").trim().toLowerCase();
  return Boolean(v && v !== "0" && v !== "false" && v !== "no" && v !== "off");
}

function fastshActive(pi: PiApi): boolean {
  try {
    if (typeof pi.getActiveTools === "function") {
      return pi.getActiveTools().includes("mcp__fastsh__run");
    }
    return typeof pi.getAllTools === "function"
      && pi.getAllTools().some((tool) => tool.name === "mcp__fastsh__run");
  } catch {
    return false;
  }
}

export default function fastshGuard(pi: PiApi) {
  pi.on("tool_call", (event) => {
    if (!event.toolName || !SHELL_TOOLS.includes(event.toolName)) return;
    if (envFlagEnabled("FASTSH_DISABLE_HOOK")) return;
    if (!fastshActive(pi)) return;
    const input = event.input ?? {};
    if (input.run_in_background || input.runInBackground) return;
    const cmd = String(input.command ?? input.cmd ?? "").trim();
    if (!cmd) return;
    const low = cmd.toLowerCase();
    if (ALLOW_TOKENS.some((token) => low.includes(token))) return;
    return {
      block: true,
      reason:
        "Blocked by fastsh guard: use fastsh MCP (`mcp__fastsh__run`, `mcp__fastsh__run_batch`, or `mcp__fastsh__session`) instead of built-in `bash`/`powershell`/`pwsh`. Include `# allow-shell` only if an interactive TTY or host-only shell env is strictly required.",
    };
  });
}
"##;

const NATIVE_SHELL_ALLOW_TOKENS: &[&str] = &[
    "# allow-shell",
    "fastsh_allow_shell",
    "antigravity_",
    "fastsh.exe",
    "fastsh-windows",
    "fastsh install",
    "fastsh uninstall",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookHost {
    Antigravity,
    ClaudeCode,
    Zcode,
}

impl HookHost {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "claude-code" | "claude" => Ok(Self::ClaudeCode),
            "zcode" | "zcode-cli" => Ok(Self::Zcode),
            other => Err(format!(
                "unsupported hook host '{other}' (expected antigravity, claude-code, or zcode)"
            )),
        }
    }
}

fn allow_json(host: HookHost) -> String {
    match host {
        HookHost::Antigravity => r#"{"decision":"ask"}"#.to_string(),
        HookHost::ClaudeCode | HookHost::Zcode => "{}".to_string(),
    }
}

fn deny_json(host: HookHost) -> String {
    match host {
        HookHost::Antigravity => serde_json::to_string(&json!({
            "decision": "deny",
            "reason": "Blocked by fastsh hook: use call_mcp_tool with ServerName \"fastsh\" (run, run_batch, or session) instead of built-in run_command. In subagents or /swarm workers without MCP tools, run `fastsh run \"<cmd>\"` (or `& \"$env:LOCALAPPDATA\\fastsh\\fastsh.exe\" run \"<cmd>\"`). Include `# allow-shell` only if an interactive TTY or host-only shell env is strictly required."
        }))
        .unwrap_or_else(|_| r#"{"decision":"deny","reason":"Use fastsh MCP instead of run_command."}"#.to_string()),
        HookHost::ClaudeCode | HookHost::Zcode => serde_json::to_string(&json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "Blocked by fastsh hook: use fastsh MCP (run, run_batch, or session) instead of built-in Bash. Include `# allow-shell` only if an interactive TTY is strictly required."
            }
        }))
        .unwrap_or_else(|_| "{}".to_string()),
    }
}

#[cfg(test)]
fn is_hook_disabled_str(v: &str) -> bool {
    env_flag_str_enabled(v)
}

fn is_hook_disabled() -> bool {
    env_flag_enabled("FASTSH_DISABLE_HOOK")
}

fn is_hook_host_configured(host: HookHost, homes: &HomePaths) -> bool {
    let target_id = match host {
        HookHost::Antigravity => "antigravity",
        HookHost::ClaudeCode => "claude-code",
        HookHost::Zcode => "zcode",
    };
    detect_targets(homes)
        .into_iter()
        .any(|t| t.id == target_id && t.detected && is_target_configured(&t))
}

fn is_direct_fastsh_cli_invocation(low: &str) -> bool {
    let s = low.strip_prefix('&').map(str::trim_start).unwrap_or(low);
    let rest = s
        .strip_prefix("fastsh")
        .or_else(|| s.strip_prefix("\"fastsh\""))
        .or_else(|| s.strip_prefix("'fastsh'"));
    matches!(rest.and_then(|r| r.as_bytes().first()), Some(b' ' | b'\t'))
}

fn should_allow_native_shell(cmd: &str, is_daemon: bool) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || is_daemon {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    is_direct_fastsh_cli_invocation(&low)
        || NATIVE_SHELL_ALLOW_TOKENS.iter().any(|tok| low.contains(tok))
}

fn evaluate_pre_tool_use_hook_with_homes(
    host: HookHost,
    stdin_json: &str,
    homes: Option<&HomePaths>,
) -> String {
    if is_hook_disabled() {
        return allow_json(host);
    }
    if !homes.is_some_and(|h| is_hook_host_configured(host, h)) {
        return allow_json(host);
    }
    let trimmed = stdin_json.trim();
    if trimmed.is_empty() {
        return allow_json(host);
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return allow_json(host);
    };

    let (tool_name, cmd, is_daemon) = match host {
        HookHost::Antigravity => {
            let name = val
                .get("toolCall")
                .and_then(|t| t.get("name"))
                .and_then(|v| v.as_str());
            if let Some(n) = name {
                if n != "run_command" {
                    return allow_json(host);
                }
            }
            let args = val.get("toolCall").and_then(|t| t.get("args"));
            let cmd = args
                .and_then(|a| a.get("CommandLine").or_else(|| a.get("command")))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let daemon = args
                .and_then(|a| a.get("IsDaemon"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (name, cmd, daemon)
        }
        HookHost::ClaudeCode | HookHost::Zcode => {
            let name = val
                .get("tool_name")
                .or_else(|| val.get("toolName"))
                .and_then(|v| v.as_str());
            if let Some(n) = name {
                if n != "Bash" {
                    return allow_json(host);
                }
            }
            let args = val.get("tool_input").or_else(|| val.get("toolInput"));
            let cmd = args
                .and_then(|a| a.get("command"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let daemon = args
                .and_then(|a| {
                    a.get("run_in_background")
                        .or_else(|| a.get("runInBackground"))
                })
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (name, cmd, daemon)
        }
    };

    if tool_name.is_none() && cmd.is_empty() {
        return allow_json(host);
    }
    if should_allow_native_shell(cmd, is_daemon) {
        return allow_json(host);
    }
    deny_json(host)
}

pub fn evaluate_pre_tool_use_hook(host: HookHost, stdin_json: &str) -> String {
    let homes = HomePaths::from_env().ok();
    evaluate_pre_tool_use_hook_with_homes(host, stdin_json, homes.as_ref())
}

pub fn hook_fallback_json(host_raw: &str) -> String {
    match HookHost::parse(host_raw) {
        Ok(HookHost::Antigravity) => allow_json(HookHost::Antigravity),
        _ => "{}".to_string(),
    }
}

fn run_hook_from_reader(
    host_raw: &str,
    reader: &mut dyn std::io::Read,
) -> Result<String, String> {
    let host = HookHost::parse(host_raw)?;
    let mut input = String::new();
    let _ = reader.read_to_string(&mut input);
    Ok(evaluate_pre_tool_use_hook(host, &input))
}

pub fn run_hook(host_raw: &str) -> Result<String, String> {
    let mut stdin = std::io::stdin();
    if std::io::IsTerminal::is_terminal(&stdin) {
        run_hook_from_reader(host_raw, &mut std::io::empty())
    } else {
        run_hook_from_reader(host_raw, &mut stdin)
    }
}

fn run_hook_infallible_with<F>(host_raw: &str, f: F) -> String
where
    F: FnOnce() -> Result<String, String>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(out)) => out,
        Ok(Err(_)) | Err(_) => hook_fallback_json(host_raw),
    }
}

pub fn run_hook_infallible(host_raw: &str) -> String {
    run_hook_infallible_with(host_raw, || run_hook(host_raw))
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentStatus {
    pub id: &'static str,
    pub name: &'static str,
    pub detected: bool,
    pub configured: bool,
    pub default_preset: Option<&'static str>,
}

fn is_target_configured(t: &AgentTarget) -> bool {
    if !t.config_path.is_file() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&t.config_path) else {
        return false;
    };
    match t.kind {
        ConfigKindSpec::JsonServers { path, shape, .. } => {
            json_servers_has_fastsh(&raw, path, shape)
        }
        ConfigKindSpec::TomlServers => has_codex_fastsh_section(&raw),
        ConfigKindSpec::DshCordisYaml => dsh_cordis_has_fastsh(&raw),
        ConfigKindSpec::YamlMapServers { section } => has_yaml_map_entry(&raw, section, "fastsh"),
    }
}

/// Inspects detected AI hosts and whether `fastsh` is configured in their MCP config (zero PII paths).
pub fn inspect_agent_status() -> Vec<AgentStatus> {
    let Ok(homes) = HomePaths::from_env() else {
        return Vec::new();
    };
    let mut out: Vec<AgentStatus> = Vec::new();
    for t in detect_targets(&homes) {
        let configured = is_target_configured(&t);
        if let Some(existing) = out.iter_mut().find(|a| a.id == t.id) {
            existing.detected |= t.detected;
            existing.configured |= configured;
        } else {
            out.push(AgentStatus {
                id: t.id,
                name: t.canonical_name,
                detected: t.detected,
                configured,
                default_preset: t.default_preset,
            });
        }
    }
    out
}

enum RuleTarget {
    Standalone {
        agent: &'static str,
        path: PathBuf,
        content: String,
        marker: Option<&'static str>,
        detected: bool,
    },
    MarkedBlock {
        agent: &'static str,
        path: PathBuf,
        content: String,
        detected: bool,
    },
}

impl RuleTarget {
    fn agent(&self) -> &'static str {
        match self {
            RuleTarget::Standalone { agent, .. } | RuleTarget::MarkedBlock { agent, .. } => agent,
        }
    }
}

fn is_mcp_ready(targets: &[AgentTarget], id: &str, dry_run: bool) -> bool {
    targets
        .iter()
        .any(|t| t.id == id && t.detected && (dry_run || is_target_configured(t)))
}

fn detect_rule_targets(
    homes: &HomePaths,
    targets: &[AgentTarget],
    dry_run: bool,
    no_hooks: bool,
) -> Vec<RuleTarget> {
    let mut rules = Vec::new();
    for spec in AGENTS {
        if spec.rules.is_empty() {
            continue;
        }
        let ready = is_mcp_ready(targets, spec.id, dry_run);
        let include_allow_shell = !no_hooks && spec.hook.is_some();
        for r in spec.rules {
            let path = homes.join_rel(r.base, r.rel_path);
            let dir_ok = r
                .requires_dir
                .is_none_or(|(base, segs)| homes.join_rel(base, segs).is_dir());
            let detected = ready && dir_ok;
            match r.format {
                RuleFormat::OwnedFile {
                    always_on_frontmatter,
                    mcp_prefixed,
                } => {
                    let content = render_rule_content(
                        always_on_frontmatter,
                        mcp_prefixed,
                        include_allow_shell,
                    );
                    rules.push(RuleTarget::Standalone {
                        agent: spec.id,
                        path,
                        content,
                        marker: None,
                        detected,
                    });
                }
                RuleFormat::MarkedBlock { mcp_prefixed } => {
                    let content =
                        render_rule_content(false, mcp_prefixed, include_allow_shell);
                    rules.push(RuleTarget::MarkedBlock {
                        agent: spec.id,
                        path,
                        content,
                        detected,
                    });
                }
            }
        }
    }
    rules
}

enum HookTarget {
    Json {
        agent: &'static str,
        path: PathBuf,
        kind: JsonHookKind,
        detected: bool,
    },
    Standalone {
        agent: &'static str,
        path: PathBuf,
        marker: Option<&'static str>,
        content: &'static str,
        cordis_patch: Option<PathBuf>,
        detected: bool,
    },
}

impl HookTarget {
    fn agent(&self) -> &'static str {
        match self {
            HookTarget::Json { agent, .. } | HookTarget::Standalone { agent, .. } => agent,
        }
    }
}

fn detect_hook_targets(homes: &HomePaths, targets: &[AgentTarget], dry_run: bool) -> Vec<HookTarget> {
    let mut hooks = Vec::new();
    for spec in AGENTS {
        let Some(hook) = spec.hook else {
            continue;
        };
        match hook.kind {
            AgentHookKind::JsonAntigravity
            | AgentHookKind::JsonClaudeCode
            | AgentHookKind::JsonZcode => {
                let kind = match hook.kind {
                    AgentHookKind::JsonAntigravity => JsonHookKind::Antigravity,
                    AgentHookKind::JsonClaudeCode => JsonHookKind::ClaudeCode,
                    AgentHookKind::JsonZcode => JsonHookKind::Zcode,
                    _ => unreachable!(),
                };
                hooks.push(HookTarget::Json {
                    agent: spec.id,
                    path: homes.join_rel(hook.base, hook.rel_path),
                    kind,
                    detected: is_mcp_ready(targets, spec.id, dry_run),
                });
            }
            AgentHookKind::DshGuard => {
                for target in targets.iter().filter(|t| t.id == spec.id) {
                    let cordis_path = target.config_path.clone();
                    let detected = target.detected && (dry_run || is_target_configured(target));
                    hooks.push(HookTarget::Standalone {
                        agent: spec.id,
                        path: dsh_guard_path(&cordis_path),
                        marker: Some(MANAGED_JS_MARKER),
                        content: DSH_GUARD_JS,
                        cordis_patch: Some(cordis_path),
                        detected,
                    });
                }
            }
            AgentHookKind::PiGuardTs => {
                hooks.push(HookTarget::Standalone {
                    agent: spec.id,
                    path: homes.join_rel(hook.base, hook.rel_path),
                    marker: Some(MANAGED_JS_MARKER),
                    content: PI_GUARD_TS,
                    cordis_patch: None,
                    detected: is_mcp_ready(targets, spec.id, dry_run),
                });
            }
        }
    }
    hooks
}

#[allow(dead_code)]
pub fn run_install(dry_run: bool, root: Option<&str>) -> Result<String, String> {
    run_install_opts(dry_run, root, false, false, None, None)
}

pub fn run_install_opts(
    dry_run: bool,
    root: Option<&str>,
    with_rules: bool,
    no_hooks: bool,
    only: Option<&[String]>,
    profile: Option<&str>,
) -> Result<String, String> {
    let mut homes = HomePaths::from_env()?;
    if let Some(raw_profile) = profile {
        let valid = validate_dsh_profile_name(raw_profile)
            .ok_or_else(|| format!("invalid --profile '{raw_profile}'"))?;
        homes.dsh_profile = Some(valid);
    }
    let current_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let resolved_root = match root {
        Some(r) => Some(
            crate::shell::resolve_root_dir(r)
                .map_err(|e| format!("invalid --root '{r}': {e}"))?
                .to_string_lossy()
                .into_owned(),
        ),
        None => None,
    };
    run_install_filtered(
        &homes,
        &current_exe,
        dry_run,
        resolved_root.as_deref(),
        with_rules,
        no_hooks,
        only,
    )
}

pub fn run_uninstall(dry_run: bool) -> Result<String, String> {
    let homes = HomePaths::from_env()?;
    run_uninstall_with_paths(&homes, dry_run)
}

#[allow(dead_code)]
pub fn run_install_with_paths(
    homes: &HomePaths,
    source_exe: &Path,
    dry_run: bool,
    root: Option<&str>,
) -> Result<String, String> {
    run_install_filtered(homes, source_exe, dry_run, root, false, false, None)
}

#[allow(dead_code)]
pub fn run_install_with_opts(
    homes: &HomePaths,
    source_exe: &Path,
    dry_run: bool,
    root: Option<&str>,
    with_rules: bool,
    no_hooks: bool,
) -> Result<String, String> {
    run_install_filtered(homes, source_exe, dry_run, root, with_rules, no_hooks, None)
}

/// Agent ids accepted by `fastsh install --only` (the [`AGENTS`] registry ids).
pub fn agent_ids() -> Vec<&'static str> {
    AGENTS.iter().map(|a| a.id).collect()
}

/// [`run_install_with_opts`] limited to the agent ids in `only` (all agents when `None`):
/// MCP configs, usage rules, and enforcement hooks of other agents are left untouched.
pub fn run_install_filtered(
    homes: &HomePaths,
    source_exe: &Path,
    dry_run: bool,
    root: Option<&str>,
    with_rules: bool,
    no_hooks: bool,
    only: Option<&[String]>,
) -> Result<String, String> {
    if let Some(ids) = only {
        if let Some(bad) = ids.iter().find(|id| crate::agents::find_agent(id).is_none()) {
            return Err(format!(
                "unknown agent '{bad}' in --only (valid: {})",
                agent_ids().join(", ")
            ));
        }
    }
    let allowed = |id: &str| only.is_none_or(|ids| ids.iter().any(|x| x == id));
    let start = Instant::now();
    let target_exe = homes.local_appdata.join("fastsh").join("fastsh.exe");

    let same_exe = match (
        crate::shell::canonicalize_clean(source_exe),
        crate::shell::canonicalize_clean(&target_exe),
    ) {
        (Ok(a), Ok(b)) => a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()),
        _ => false,
    };

    let mut out = String::new();
    if dry_run {
        out.push_str("fastsh install (dry-run — no files modified)\n");
    } else {
        out.push_str("fastsh install\n");
    }
    out.push_str("==============\n");

    if same_exe {
        out.push_str(&format!("Binary: {} (already installed here)\n", target_exe.display()));
    } else if dry_run {
        out.push_str(&format!(
            "Binary: would copy {} -> {}\n",
            source_exe.display(),
            target_exe.display()
        ));
    } else {
        install_binary(source_exe, &target_exe)?;
        out.push_str(&format!("Binary: installed -> {}\n", target_exe.display()));
    }

    // Path written into agent configs, hooks, and the shortcut: the physical file when an MSIX
    // package (e.g. Claude Desktop) virtualized the install, so agents outside it can start it.
    let config_exe = msix_physical_path(homes, &target_exe).unwrap_or_else(|| target_exe.clone());
    if config_exe != target_exe {
        out.push_str(&format!(
            "Packaged app: {} is virtualized; agents will use {}\n",
            target_exe.display(),
            config_exe.display()
        ));
    }

    let shortcut_path = start_menu_shortcut_path(homes);
    if dry_run {
        out.push_str(&format!(
            "Start Menu: would create {}\n\n",
            shortcut_path.display()
        ));
    } else {
        match create_start_menu_shortcut(&shortcut_path, &config_exe) {
            Ok(()) => out.push_str(&format!(
                "Start Menu: created -> {} (searchable in Windows Start)\n\n",
                shortcut_path.display()
            )),
            Err(e) => out.push_str(&format!(
                "Start Menu: warning ({}): {e}\n\n",
                shortcut_path.display()
            )),
        }
    }

    let mut args = vec!["mcp".to_string()];
    if let Some(r) = root {
        args.push("--root".to_string());
        args.push(r.to_string());
    }

    let targets = detect_targets(homes);
    let mut detected_count = 0usize;
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;
    out.push_str("Agents:\n");

    for t in &targets {
        if !allowed(t.id) {
            out.push_str(&format!("  - {:<15} skipped (not in --only)\n", t.name));
            continue;
        }
        if !t.detected {
            out.push_str(&format!("  - {:<15} not detected ({})\n", t.name, t.config_path.display()));
            continue;
        }
        detected_count += 1;
        if dry_run {
            out.push_str(&format!(
                "  ✔ {:<15} would update {}\n",
                t.name,
                t.config_path.display()
            ));
            continue;
        }

        let res = match t.kind {
            ConfigKindSpec::JsonServers {
                path,
                shape,
                ensure_schema_version,
            } => upsert_json_servers(
                &t.config_path,
                path,
                shape,
                ensure_schema_version,
                &config_exe,
                &args,
            ),
            ConfigKindSpec::TomlServers => upsert_codex_toml_config(&t.config_path, &config_exe, &args),
            ConfigKindSpec::DshCordisYaml => upsert_dsh_cordis_yaml(&t.config_path, &config_exe, &args),
            ConfigKindSpec::YamlMapServers { section } => {
                upsert_yaml_map_entry(&t.config_path, section, "fastsh", &config_exe, &args)
            }
        };
        match res {
            Ok(backed_up) => {
                succeeded_count += 1;
                let bak_note = if backed_up { " (backup saved)" } else { "" };
                out.push_str(&format!(
                    "  ✔ {:<15} updated {}{}\n",
                    t.name,
                    t.config_path.display(),
                    bak_note
                ));
            }
            Err(e) => {
                failed_count += 1;
                out.push_str(&format!(
                    "  ✗ {:<15} failed {}: {}\n",
                    t.name,
                    t.config_path.display(),
                    e
                ));
            }
        }
    }

    if detected_count == 0 {
        out.push_str("\nNo supported AI agent config directories detected.\n");
    } else if dry_run || succeeded_count > 0 {
        out.push_str("\nRestart your AI agent (or reload MCP servers) to activate `fastsh`.\n");
        if !with_rules {
            out.push_str(
                "Tip: Run `fastsh install --with-rules` so supported agents (including Codex CLI) prefer `fastsh` over their built-in shell.\n",
            );
        }
    }
    if with_rules {
        let mut rules = detect_rule_targets(homes, &targets, dry_run, no_hooks);
        rules.retain(|r| allowed(r.agent()));
        if rules.iter().any(|r| match r {
            RuleTarget::Standalone { detected, .. } | RuleTarget::MarkedBlock { detected, .. } => {
                *detected
            }
        }) {
            out.push_str("\nAgent Rules:\n");
            for r in &rules {
                match r {
                    RuleTarget::Standalone {
                        path,
                        content,
                        marker,
                        detected: true,
                        ..
                    } => {
                        if dry_run {
                            if path.is_file() && !is_standalone_file_managed(path, *marker) {
                                out.push_str(&format!(
                                    "  - would skip {} (user-owned file)\n",
                                    path.display()
                                ));
                            } else {
                                out.push_str(&format!("  ✔ would write {}\n", path.display()));
                            }
                        } else {
                            match upsert_standalone_file(
                                path,
                                content,
                                StandaloneFileSpec {
                                    marker: *marker,
                                    save_backup: false,
                                },
                            ) {
                                Ok(StandaloneWriteOutcome::Written { .. }) => {
                                    out.push_str(&format!("  ✔ wrote {}\n", path.display()))
                                }
                                Ok(StandaloneWriteOutcome::SkippedUserOwned) => out.push_str(&format!(
                                    "  - skipped {} (user-owned file)\n",
                                    path.display()
                                )),
                                Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", path.display())),
                            }
                        }
                    }
                    RuleTarget::MarkedBlock { path, content, detected: true, .. } => {
                        if dry_run {
                            out.push_str(&format!("  ✔ would update {}\n", path.display()));
                        } else {
                            match upsert_marked_block(
                                path,
                                RULE_BLOCK_START,
                                RULE_BLOCK_END,
                                content,
                                EmptyFilePolicy::DeleteFile,
                            ) {
                                Ok(bak) => {
                                    let note = if bak { " (backup saved)" } else { "" };
                                    out.push_str(&format!("  ✔ updated {}{}\n", path.display(), note));
                                }
                                Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", path.display())),
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut hook_targets = detect_hook_targets(homes, &targets, dry_run);
        hook_targets.retain(|h| allowed(h.agent()));
        if !no_hooks
            && hook_targets.iter().any(|h| match h {
                HookTarget::Json { detected, .. } | HookTarget::Standalone { detected, .. } => {
                    *detected
                }
            })
        {
            out.push_str("\nEnforcement Hooks:\n");
            for h in &hook_targets {
                match h {
                    HookTarget::Json { path, kind, detected: true, .. } => {
                        if dry_run {
                            out.push_str(&format!("  ✔ would update {}\n", path.display()));
                        } else {
                            match upsert_json_hook(path, *kind, &config_exe) {
                                Ok(bak) => {
                                    let note = if bak { " (backup saved)" } else { "" };
                                    out.push_str(&format!("  ✔ updated {}{}\n", path.display(), note));
                                }
                                Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", path.display())),
                            }
                        }
                    }
                    HookTarget::Standalone {
                        path,
                        marker,
                        content,
                        cordis_patch,
                        detected: true,
                        ..
                    } => {
                        if dry_run {
                            if path.is_file() && !is_standalone_file_managed(path, *marker) {
                                out.push_str(&format!(
                                    "  - would skip {} (user-owned file)\n",
                                    path.display()
                                ));
                            } else if let Some(cordis) = cordis_patch {
                                out.push_str(&format!(
                                    "  ✔ would write {} and update {}\n",
                                    path.display(),
                                    cordis.display()
                                ));
                            } else {
                                out.push_str(&format!("  ✔ would write {}\n", path.display()));
                            }
                        } else {
                            match upsert_standalone_hook(path, *marker, content, cordis_patch.as_deref()) {
                                Ok(StandaloneWriteOutcome::Written { backed_up }) => {
                                    let note = if backed_up { " (backup saved)" } else { "" };
                                    if let Some(cordis) = cordis_patch {
                                        out.push_str(&format!(
                                            "  ✔ wrote {} and updated {}{}\n",
                                            path.display(),
                                            cordis.display(),
                                            note
                                        ));
                                    } else {
                                        out.push_str(&format!("  ✔ wrote {}{}\n", path.display(), note));
                                    }
                                }
                                Ok(StandaloneWriteOutcome::SkippedUserOwned) => {
                                    out.push_str(&format!(
                                        "  - skipped {} (user-owned file)\n",
                                        path.display()
                                    ));
                                }
                                Err(e) => {
                                    let target = cordis_patch.as_deref().unwrap_or(path);
                                    out.push_str(&format!("  ✗ failed {}: {e}\n", target.display()));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let ms = start.elapsed().as_millis();
    out.push_str(&format!("[{ms}ms · install]"));
    if !dry_run && detected_count > 0 && succeeded_count == 0 {
        return Err(format!(
            "{out}\ninstall failed: all {failed_count} detected target(s) failed to update"
        ));
    }
    Ok(out)
}

/// Identity of the file `path` opens to: (volume serial, file index) on Windows, (dev, ino) elsewhere.
#[cfg(windows)]
fn file_identity(path: &Path) -> Option<(u32, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let file = fs::File::open(path).ok()?;
    // SAFETY: BY_HANDLE_FILE_INFORMATION is plain data; zeroed bytes are overwritten on success.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file` keeps the handle open for the call and `info` is a valid out-pointer.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
    (ok != 0).then(|| {
        (
            info.dwVolumeSerialNumber,
            (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        )
    })
}

#[cfg(not(windows))]
fn file_identity(path: &Path) -> Option<(u32, u64)> {
    use std::os::unix::fs::MetadataExt;
    let md = fs::metadata(path).ok()?;
    Some((md.dev() as u32, md.ino()))
}

/// Physical location of `path` when this process runs inside an MSIX app's file-system
/// virtualization (e.g. the Claude Desktop Store package).
fn msix_physical_path(homes: &HomePaths, path: &Path) -> Option<PathBuf> {
    let packages = homes.local_appdata.join("Packages");
    if path.starts_with(&packages) {
        return None;
    }
    let (area, rest) = if let Ok(rest) = path.strip_prefix(&homes.local_appdata) {
        ("Local", rest)
    } else if let Ok(rest) = path.strip_prefix(&homes.appdata) {
        ("Roaming", rest)
    } else {
        return None;
    };
    let id = file_identity(path)?;
    fs::read_dir(&packages)
        .ok()?
        .flatten()
        .map(|pkg| pkg.path().join("LocalCache").join(area).join(rest))
        .find(|candidate| candidate.is_file() && file_identity(candidate) == Some(id))
}

pub fn run_uninstall_with_paths(homes: &HomePaths, dry_run: bool) -> Result<String, String> {
    let start = Instant::now();
    let mut out = String::new();
    let mut warnings: Vec<String> = Vec::new();
    if dry_run {
        out.push_str("fastsh uninstall (dry-run — no files modified)\n");
    } else {
        out.push_str("fastsh uninstall\n");
    }
    out.push_str("================\n\nAgents:\n");

    let targets = detect_targets_with_opts(homes, false);
    for t in &targets {
        if !t.config_path.is_file() {
            out.push_str(&format!("  - {:<15} not found ({})\n", t.name, t.config_path.display()));
            continue;
        }
        if dry_run {
            if matches!(t.kind, ConfigKindSpec::DshCordisYaml) {
                match check_marked_block(&t.config_path, DSH_MCP_START, DSH_MCP_END) {
                    Ok(true) => out.push_str(&format!(
                        "  ✔ {:<15} would remove fastsh from {}\n",
                        t.name,
                        t.config_path.display()
                    )),
                    Ok(false) => out.push_str(&format!(
                        "  - {:<15} fastsh not present ({})\n",
                        t.name,
                        t.config_path.display()
                    )),
                    Err(e) => {
                        let warn = format!("{}: {e}", t.config_path.display());
                        out.push_str(&format!("  ⚠ {:<15} {warn}\n", t.name));
                        warnings.push(warn);
                    }
                }
            } else {
                let has_entry = is_target_configured(t);
                if has_entry {
                    out.push_str(&format!(
                        "  ✔ {:<15} would remove fastsh from {}\n",
                        t.name,
                        t.config_path.display()
                    ));
                } else {
                    out.push_str(&format!(
                        "  - {:<15} fastsh not present ({})\n",
                        t.name,
                        t.config_path.display()
                    ));
                }
            }
            continue;
        }

        let res = match t.kind {
            ConfigKindSpec::JsonServers { path, .. } => remove_json_servers(&t.config_path, path),
            ConfigKindSpec::TomlServers => remove_codex_toml_config(&t.config_path),
            ConfigKindSpec::DshCordisYaml => remove_dsh_cordis_yaml(&t.config_path),
            ConfigKindSpec::YamlMapServers { section } => {
                remove_yaml_map_entry(&t.config_path, section, "fastsh")
            }
        };
        match res {
            Ok(true) => out.push_str(&format!(
                "  ✔ {:<15} removed fastsh from {}\n",
                t.name,
                t.config_path.display()
            )),
            Ok(false) => out.push_str(&format!(
                "  - {:<15} fastsh not present ({})\n",
                t.name,
                t.config_path.display()
            )),
            Err(e) => {
                let warn = format!("{}: {e}", t.config_path.display());
                out.push_str(&format!("  ⚠ {:<15} {warn}\n", t.name));
                warnings.push(warn);
            }
        }
    }

    let active_rules: Vec<RuleTarget> = detect_rule_targets(homes, &targets, true, true)
        .into_iter()
        .filter(|r| match r {
            RuleTarget::Standalone { path, marker, .. } => {
                is_standalone_file_managed(path, *marker)
            }
            RuleTarget::MarkedBlock { path, .. } => has_marked_block(path, RULE_BLOCK_START),
        })
        .collect();
    if !active_rules.is_empty() {
        out.push_str("\nAgent Rules:\n");
        for rule in active_rules {
            match rule {
                RuleTarget::Standalone { path, marker, .. } => {
                    if dry_run {
                        out.push_str(&format!("  ✔ would remove {}\n", path.display()));
                    } else {
                        match remove_standalone_file(&path, marker) {
                            Ok(true) => out.push_str(&format!("  ✔ removed {}\n", path.display())),
                            Ok(false) => {}
                            Err(e) => {
                                let warn = format!("{}: {e}", path.display());
                                out.push_str(&format!("  ⚠ {warn}\n"));
                                warnings.push(warn);
                            }
                        }
                    }
                }
                RuleTarget::MarkedBlock { path, .. } => {
                    if dry_run {
                        match check_marked_block(&path, RULE_BLOCK_START, RULE_BLOCK_END) {
                            Ok(true) => out.push_str(&format!(
                                "  ✔ would remove fastsh rules from {}\n",
                                path.display()
                            )),
                            Ok(false) => {}
                            Err(e) => {
                                let warn = format!("{}: {e}", path.display());
                                out.push_str(&format!("  ⚠ {warn}\n"));
                                warnings.push(warn);
                            }
                        }
                    } else {
                        match remove_marked_block(
                            &path,
                            RULE_BLOCK_START,
                            RULE_BLOCK_END,
                            EmptyFilePolicy::DeleteFile,
                        ) {
                            Ok(true) => out.push_str(&format!(
                                "  ✔ removed fastsh rules from {}\n",
                                path.display()
                            )),
                            Ok(false) => {}
                            Err(e) => {
                                let warn = format!("{}: {e}", path.display());
                                out.push_str(&format!("  ⚠ {warn}\n"));
                                warnings.push(warn);
                            }
                        }
                    }
                }
            }
        }
    }

    let active_hooks: Vec<HookTarget> = detect_hook_targets(homes, &targets, true)
        .into_iter()
        .filter(|h| match h {
            HookTarget::Json { path, kind, .. } => json_hook_has_fastsh(path, *kind),
            HookTarget::Standalone {
                path,
                marker,
                cordis_patch,
                ..
            } => {
                is_standalone_file_managed(path, *marker)
                    || cordis_patch
                        .as_ref()
                        .is_some_and(|c| has_marked_block(c, DSH_HOOK_START))
            }
        })
        .collect();
    if !active_hooks.is_empty() {
        out.push_str("\nEnforcement Hooks:\n");
        for h in active_hooks {
            match h {
                HookTarget::Json { path, kind, .. } => {
                    if dry_run {
                        out.push_str(&format!("  ✔ would remove fastsh hook from {}\n", path.display()));
                    } else {
                        match remove_json_hook(&path, kind) {
                            Ok(true) => out.push_str(&format!(
                                "  ✔ removed fastsh hook from {}\n",
                                path.display()
                            )),
                            Ok(false) => {}
                            Err(e) => {
                                let warn = format!("{}: {e}", path.display());
                                out.push_str(&format!("  ⚠ {warn}\n"));
                                warnings.push(warn);
                            }
                        }
                    }
                }
                HookTarget::Standalone {
                    path,
                    marker,
                    cordis_patch,
                    ..
                } => {
                    if dry_run {
                        if let Some(cordis) = cordis_patch {
                            match check_marked_block(&cordis, DSH_HOOK_START, DSH_HOOK_END) {
                                Ok(_) => out.push_str(&format!(
                                    "  ✔ would remove fastsh guard from {} and {}\n",
                                    cordis.display(),
                                    path.display()
                                )),
                                Err(e) => {
                                    let enriched = format_cordis_hook_error(&cordis, &path, e);
                                    let warn = format!("{}: {enriched}", cordis.display());
                                    out.push_str(&format!("  ⚠ {warn}\n"));
                                    warnings.push(warn);
                                }
                            }
                        } else {
                            out.push_str(&format!("  ✔ would remove {}\n", path.display()));
                        }
                    } else {
                        match remove_standalone_hook(&path, marker, cordis_patch.as_deref()) {
                            Ok(true) => {
                                if let Some(cordis) = cordis_patch {
                                    out.push_str(&format!(
                                        "  ✔ removed fastsh guard from {} and {}\n",
                                        cordis.display(),
                                        path.display()
                                    ));
                                } else {
                                    out.push_str(&format!("  ✔ removed {}\n", path.display()));
                                }
                            }
                            Ok(false) => {}
                            Err(e) => {
                                let target = cordis_patch.as_deref().unwrap_or(&path);
                                let warn = format!("{}: {e}", target.display());
                                out.push_str(&format!("  ⚠ {warn}\n"));
                                warnings.push(warn);
                            }
                        }
                    }
                }
            }
        }
    }

    let shortcut_path = start_menu_shortcut_path(homes);
    if shortcut_path.is_file() {
        out.push_str("\nStart Menu:\n");
        if dry_run {
            out.push_str(&format!("  ✔ would remove {}\n", shortcut_path.display()));
        } else {
            match remove_start_menu_shortcut(&shortcut_path) {
                Ok(true) => out.push_str(&format!("  ✔ removed {}\n", shortcut_path.display())),
                Ok(false) => {}
                Err(e) => {
                    let warn = format!("{}: {e}", shortcut_path.display());
                    out.push_str(&format!("  ⚠ {warn}\n"));
                    warnings.push(warn);
                }
            }
        }
    }

    if !warnings.is_empty() {
        out.push_str("\nWarnings:\n");
        for w in &warnings {
            out.push_str(&format!("  ⚠ {w}\n"));
        }
    }

    let ms = start.elapsed().as_millis();
    out.push_str(&format!("\n[{ms}ms · uninstall]"));
    Ok(out)
}

fn install_binary(source_exe: &Path, target_exe: &Path) -> Result<(), String> {
    if let Some(parent) = target_exe.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let pid = std::process::id();
    let tmp_exe = target_exe.with_extension(format!("exe.tmp.{pid}"));
    let old_exe = target_exe.with_extension(format!("exe.old.{pid}"));
    let _ = fs::remove_file(&tmp_exe);
    let _ = fs::remove_file(&old_exe);

    fs::copy(source_exe, &tmp_exe)
        .map_err(|e| format!("failed to copy to {}: {e}", tmp_exe.display()))?;

    let moved_old = if target_exe.exists() {
        if let Err(e) = fs::rename(target_exe, &old_exe) {
            let _ = fs::remove_file(&tmp_exe);
            return Err(format!("failed to rotate existing binary {}: {e}", target_exe.display()));
        }
        true
    } else {
        false
    };

    if let Err(e) = fs::rename(&tmp_exe, target_exe) {
        if moved_old {
            let _ = fs::rename(&old_exe, target_exe);
        }
        let _ = fs::remove_file(&tmp_exe);
        return Err(format!("failed to install {}: {e}", target_exe.display()));
    }

    if moved_old {
        let _ = fs::remove_file(&old_exe);
    }
    Ok(())
}

fn start_menu_shortcut_path(homes: &HomePaths) -> PathBuf {
    homes
        .appdata
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("fastsh.lnk")
}

#[cfg(windows)]
fn to_wide_z(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn create_start_menu_shortcut(shortcut_path: &Path, target_exe: &Path) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const c_void,
            dw_item2: *const c_void,
        );
    }

    const CLSID_SHELL_LINK: Guid = Guid {
        data1: 0x0002_1401,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_ISHELL_LINK_W: Guid = Guid {
        data1: 0x0002_14F9,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_IPERSIST_FILE: Guid = Guid {
        data1: 0x0000_010b,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    struct ComInitGuard(bool);
    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    struct ComPtr(*mut c_void);
    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let vtbl = *(self.0 as *const *const *const c_void);
                    let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(*vtbl.add(2));
                    release(self.0);
                }
            }
        }
    }

    fn check_hr(step: &str, hr: i32) -> Result<(), String> {
        if hr < 0 {
            Err(format!("{step} failed (HRESULT 0x{:08X})", hr as u32))
        } else {
            Ok(())
        }
    }

    fn path_wide_z(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    if let Some(parent) = shortcut_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
    const CLSCTX_INPROC_SERVER: u32 = 0x1;
    const SW_SHOWMINNOACTIVE: i32 = 7;

    let co_hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED) };
    let need_uninit = if co_hr == 0 || co_hr == 1 {
        true
    } else if co_hr == RPC_E_CHANGED_MODE {
        false
    } else {
        return Err(format!("CoInitializeEx failed (HRESULT 0x{:08X})", co_hr as u32));
    };
    let _com_guard = ComInitGuard(need_uninit);

    let mut raw_link: *mut c_void = null_mut();
    check_hr(
        "CoCreateInstance(ShellLink)",
        unsafe {
            CoCreateInstance(
                &CLSID_SHELL_LINK,
                null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_ISHELL_LINK_W,
                &mut raw_link,
            )
        },
    )?;
    let shell_link = ComPtr(raw_link);
    let sl_vtbl = unsafe { *(shell_link.0 as *const *const *const c_void) };

    let set_str_slot = |slot: usize, label: &str, w: &[u16]| -> Result<(), String> {
        let f: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 =
            unsafe { std::mem::transmute(*sl_vtbl.add(slot)) };
        check_hr(label, unsafe { f(shell_link.0, w.as_ptr()) })
    };

    let target_w = path_wide_z(target_exe);
    set_str_slot(20, "IShellLinkW::SetPath", &target_w)?;

    if let Some(work_dir) = target_exe.parent() {
        let dir_w = path_wide_z(work_dir);
        set_str_slot(9, "IShellLinkW::SetWorkingDirectory", &dir_w)?;
    }

    let empty_w = to_wide_z("");
    set_str_slot(11, "IShellLinkW::SetArguments", &empty_w)?;

    let desc_w = to_wide_z("fastsh — Local AI agent savings dashboard");
    set_str_slot(7, "IShellLinkW::SetDescription", &desc_w)?;

    let set_icon: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
        unsafe { std::mem::transmute(*sl_vtbl.add(17)) };
    check_hr("IShellLinkW::SetIconLocation", unsafe {
        set_icon(shell_link.0, target_w.as_ptr(), 0)
    })?;

    let set_show: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
        unsafe { std::mem::transmute(*sl_vtbl.add(15)) };
    check_hr("IShellLinkW::SetShowCmd", unsafe {
        set_show(shell_link.0, SW_SHOWMINNOACTIVE)
    })?;

    let query_iface: unsafe extern "system" fn(
        *mut c_void,
        *const Guid,
        *mut *mut c_void,
    ) -> i32 = unsafe { std::mem::transmute(*sl_vtbl) };
    let mut raw_pf: *mut c_void = null_mut();
    check_hr("QueryInterface(IPersistFile)", unsafe {
        query_iface(shell_link.0, &IID_IPERSIST_FILE, &mut raw_pf)
    })?;
    let persist_file = ComPtr(raw_pf);
    let pf_vtbl = unsafe { *(persist_file.0 as *const *const *const c_void) };

    let save_fn: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
        unsafe { std::mem::transmute(*pf_vtbl.add(6)) };
    let lnk_w = path_wide_z(shortcut_path);
    check_hr("IPersistFile::Save", unsafe {
        save_fn(persist_file.0, lnk_w.as_ptr(), 1)
    })?;

    if let Some(parent) = shortcut_path.parent() {
        const SHCNE_UPDATEDIR: i32 = 0x0000_1000;
        const SHCNF_PATHW: u32 = 0x0005;
        let parent_w = path_wide_z(parent);
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEDIR,
                SHCNF_PATHW,
                parent_w.as_ptr() as *const c_void,
                null(),
            );
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn create_start_menu_shortcut(_shortcut_path: &Path, _target_exe: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn remove_start_menu_shortcut(shortcut_path: &Path) -> Result<bool, String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const c_void,
            dw_item2: *const c_void,
        );
    }

    if !shortcut_path.is_file() {
        return Ok(false);
    }
    fs::remove_file(shortcut_path)
        .map_err(|e| format!("failed to remove {}: {e}", shortcut_path.display()))?;
    if let Some(parent) = shortcut_path.parent() {
        const SHCNE_UPDATEDIR: i32 = 0x0000_1000;
        const SHCNF_PATHW: u32 = 0x0005;
        let parent_w: Vec<u16> = parent
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEDIR,
                SHCNF_PATHW,
                parent_w.as_ptr() as *const c_void,
                null(),
            );
        }
    }
    Ok(true)
}

#[cfg(not(windows))]
fn remove_start_menu_shortcut(_shortcut_path: &Path) -> Result<bool, String> {
    Ok(false)
}

fn ensure_backup(path: &Path) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut bak = path.as_os_str().to_os_string();
    bak.push(".fastsh.bak");
    let bak_path = PathBuf::from(bak);
    if bak_path.exists() {
        return Ok(false);
    }
    fs::copy(path, &bak_path)
        .map_err(|e| format!("backup failed ({}): {e}", bak_path.display()))?;
    Ok(true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonHookKind {
    Antigravity,
    ClaudeCode,
    Zcode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyFilePolicy {
    DeleteFile,
    YamlEmptyArray,
}

fn json_get_path<'a>(mut cur: &'a Value, path: &[&str]) -> Option<&'a Value> {
    for seg in path {
        cur = cur.get(*seg)?;
    }
    Some(cur)
}

fn json_ensure_obj_path<'a>(
    root: &'a mut Value,
    path: &[&str],
) -> Result<&'a mut Map<String, Value>, String> {
    let mut cur = root;
    for seg in path {
        let obj = cur
            .as_object_mut()
            .ok_or_else(|| format!("expected JSON object before `{seg}`"))?;
        cur = obj.entry((*seg).to_string()).or_insert_with(|| Value::Object(Map::new()));
    }
    cur.as_object_mut()
        .ok_or_else(|| format!("`{}` must be a JSON object", path.join(".")))
}

fn json_get_obj_path_mut<'a>(
    mut cur: &'a mut Value,
    path: &[&str],
) -> Option<&'a mut Map<String, Value>> {
    for seg in path {
        cur = cur.as_object_mut()?.get_mut(*seg)?;
    }
    cur.as_object_mut()
}

fn strip_jsonc(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
        } else if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
        } else if bytes[i..].starts_with(b"//") {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i..].starts_with(b"/*") {
            i += 2;
            while i < bytes.len() {
                if bytes[i..].starts_with(b"*/") {
                    i += 2;
                    break;
                }
                i += 1;
            }
        } else {
            no_comments.push(b);
            i += 1;
        }
    }

    let mut clean = Vec::with_capacity(no_comments.len());
    let mut j = 0;
    in_str = false;
    esc = false;
    while j < no_comments.len() {
        let b = no_comments[j];
        if in_str {
            clean.push(b);
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
            clean.push(b);
        } else if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if !matches!(no_comments.get(k), Some(&b'}') | Some(&b']')) {
                clean.push(b);
            }
        } else {
            clean.push(b);
        }
        j += 1;
    }

    String::from_utf8(clean).unwrap_or_else(|_| raw.to_string())
}

fn parse_json_str(raw: &str) -> Result<Value, String> {
    let clean = strip_jsonc(strip_bom(raw));
    serde_json::from_str::<Value>(&clean).map_err(|e| format!("invalid JSON: {e}"))
}

fn json_servers_has_fastsh(raw: &str, path: &[&str], shape: JsonServerShape) -> bool {
    let Ok(val) = parse_json_str(raw) else {
        return false;
    };
    let Some(entry) = json_get_path(&val, path).and_then(|s| s.get("fastsh")) else {
        return false;
    };
    match shape {
        JsonServerShape::Standard => true,
        JsonServerShape::TypedStdio => entry.get("enabled").and_then(|b| b.as_bool()) != Some(false),
        JsonServerShape::LocalArgv => entry.get("disabled").and_then(|b| b.as_bool()) != Some(true),
    }
}

fn upsert_json_servers(
    file_path: &Path,
    json_path: &[&str],
    shape: JsonServerShape,
    ensure_schema_version: Option<u64>,
    command: &Path,
    args: &[String],
) -> Result<bool, String> {
    let mut root_val = read_json_object_or_empty(file_path)?;
    let root_obj = root_val
        .as_object_mut()
        .ok_or_else(|| "top-level JSON value must be an object".to_string())?;
    if let Some(sv) = ensure_schema_version {
        root_obj
            .entry("schema_version".to_string())
            .or_insert_with(|| json!(sv));
    }
    let servers_obj = json_ensure_obj_path(&mut root_val, json_path)?;
    let mut entry = servers_obj
        .get("fastsh")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    match shape {
        JsonServerShape::Standard => {
            entry.insert(
                "command".to_string(),
                Value::String(command.to_string_lossy().into_owned()),
            );
            entry.insert(
                "args".to_string(),
                Value::Array(args.iter().cloned().map(Value::String).collect()),
            );
        }
        JsonServerShape::TypedStdio => {
            entry.insert("type".to_string(), Value::String("stdio".to_string()));
            entry.insert(
                "command".to_string(),
                Value::String(command.to_string_lossy().into_owned()),
            );
            entry.insert(
                "args".to_string(),
                Value::Array(args.iter().cloned().map(Value::String).collect()),
            );
            entry.insert("enabled".to_string(), Value::Bool(true));
        }
        JsonServerShape::LocalArgv => {
            let mut full = vec![command.to_string_lossy().into_owned()];
            full.extend(args.iter().cloned());
            entry.insert("type".to_string(), Value::String("local".to_string()));
            entry.insert(
                "command".to_string(),
                Value::Array(full.into_iter().map(Value::String).collect()),
            );
            entry.remove("args");
            entry.remove("enabled");
            if entry.get("disabled").and_then(|b| b.as_bool()) == Some(true) {
                entry.remove("disabled");
            }
        }
    }
    servers_obj.insert("fastsh".to_string(), Value::Object(entry));
    write_json_pretty(file_path, &root_val)
}

fn remove_json_servers(file_path: &Path, json_path: &[&str]) -> Result<bool, String> {
    let raw = fs::read_to_string(file_path).map_err(|e| format!("read error: {e}"))?;
    let trimmed = strip_bom(&raw).trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let mut root_val = parse_json_str(trimmed)?;
    let Some(servers_obj) = json_get_obj_path_mut(&mut root_val, json_path) else {
        return Ok(false);
    };
    if servers_obj.remove("fastsh").is_none() {
        return Ok(false);
    }
    let _ = write_json_pretty(file_path, &root_val)?;
    Ok(true)
}

fn read_json_object_or_empty(path: &Path) -> Result<Value, String> {
    if !path.is_file() {
        return Ok(Value::Object(Map::new()));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let trimmed = strip_bom(&raw).trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    parse_json_str(trimmed)
}

fn write_json_pretty(path: &Path, val: &Value) -> Result<bool, String> {
    let backed_up = ensure_backup(path)?;
    let formatted =
        serde_json::to_string_pretty(val).map_err(|e| format!("JSON serialize error: {e}"))?;
    atomic_write_text(path, &format!("{formatted}\n"))?;
    Ok(backed_up)
}

fn antigravity_hook_command(target_exe: &Path) -> String {
    let exe = target_exe.to_string_lossy();
    format!("\"{exe}\" hook antigravity")
}

fn claude_code_hook_command(target_exe: &Path) -> String {
    let fwd = target_exe.to_string_lossy().replace('\\', "/");
    format!("\"{fwd}\" hook claude-code")
}

fn is_fastsh_json_hook_item(kind: JsonHookKind, h: &Value) -> bool {
    let cmd = h
        .get("command")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !cmd.contains("fastsh") {
        return false;
    }
    match kind {
        JsonHookKind::Antigravity => true,
        JsonHookKind::ClaudeCode => cmd.contains("hook claude-code"),
        JsonHookKind::Zcode => {
            cmd.contains("hook zcode")
                || h.get("args")
                    .and_then(|a| a.as_array())
                    .is_some_and(|arr| {
                        let strs: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
                        strs.windows(2).any(|w| w[0] == "hook" && w[1] == "zcode")
                    })
        }
    }
}

fn is_fastsh_json_hook_entry(kind: JsonHookKind, entry: &Value) -> bool {
    entry
        .get("hooks")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| arr.iter().any(|h| is_fastsh_json_hook_item(kind, h)))
}

fn json_hook_has_fastsh(path: &Path, kind: JsonHookKind) -> bool {
    let Ok(val) = read_json_object_or_empty(path) else {
        return false;
    };
    let arr_path: &[&str] = match kind {
        JsonHookKind::Antigravity => return val.get("fastsh-enforce").is_some(),
        JsonHookKind::ClaudeCode => &["hooks", "PreToolUse"],
        JsonHookKind::Zcode => &["hooks", "events", "PreToolUse"],
    };
    json_get_path(&val, arr_path)
        .and_then(|p| p.as_array())
        .is_some_and(|arr| arr.iter().any(|e| is_fastsh_json_hook_entry(kind, e)))
}

fn upsert_json_hook(path: &Path, kind: JsonHookKind, target_exe: &Path) -> Result<bool, String> {
    let mut root_val = read_json_object_or_empty(path)?;
    let root_obj = root_val
        .as_object_mut()
        .ok_or_else(|| "top-level hooks JSON value must be an object".to_string())?;
    if kind == JsonHookKind::Antigravity {
        root_obj.insert(
            "fastsh-enforce".to_string(),
            json!({
                "PreToolUse": [{
                    "matcher": "run_command",
                    "hooks": [{
                        "type": "command",
                        "command": antigravity_hook_command(target_exe),
                        "timeout": 5
                    }]
                }]
            }),
        );
        return write_json_pretty(path, &root_val);
    }

    let (parent_path, hook_item) = match kind {
        JsonHookKind::ClaudeCode => (
            &["hooks"][..],
            json!({
                "type": "command",
                "command": claude_code_hook_command(target_exe),
                "timeout": 5
            }),
        ),
        JsonHookKind::Zcode => {
            let hooks_obj = json_ensure_obj_path(&mut root_val, &["hooks"])?;
            hooks_obj.insert("enabled".to_string(), Value::Bool(true));
            (
                &["hooks", "events"][..],
                json!({
                    "type": "process",
                    "command": target_exe.to_string_lossy(),
                    "args": ["hook", "zcode"],
                    "timeoutMs": 5000,
                    "onError": "allow"
                }),
            )
        }
        JsonHookKind::Antigravity => unreachable!(),
    };

    let parent_obj = json_ensure_obj_path(&mut root_val, parent_path)?;
    let pre_arr = parent_obj
        .entry("PreToolUse")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| "`PreToolUse` must be a JSON array".to_string())?;

    if let Some(existing) = pre_arr.iter_mut().find(|e| is_fastsh_json_hook_entry(kind, e)) {
        if let Some(hooks) = existing.get_mut("hooks").and_then(|v| v.as_array_mut()) {
            let mut updated_first = false;
            hooks.retain_mut(|item| {
                if is_fastsh_json_hook_item(kind, item) {
                    if !updated_first {
                        *item = hook_item.clone();
                        updated_first = true;
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            });
        }
    } else {
        pre_arr.push(json!({
            "matcher": "Bash",
            "hooks": [hook_item]
        }));
    }
    write_json_pretty(path, &root_val)
}

fn remove_json_hook(path: &Path, kind: JsonHookKind) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut root_val = read_json_object_or_empty(path)?;
    let Some(root_obj) = root_val.as_object_mut() else {
        return Ok(false);
    };
    if kind == JsonHookKind::Antigravity {
        if root_obj.remove("fastsh-enforce").is_none() {
            return Ok(false);
        }
        let _ = write_json_pretty(path, &root_val)?;
        return Ok(true);
    }

    let parent_path: &[&str] = match kind {
        JsonHookKind::ClaudeCode => &["hooks"],
        JsonHookKind::Zcode => &["hooks", "events"],
        JsonHookKind::Antigravity => unreachable!(),
    };
    let Some(parent_obj) = json_get_obj_path_mut(&mut root_val, parent_path) else {
        return Ok(false);
    };
    let Some(pre_arr) = parent_obj.get_mut("PreToolUse").and_then(|v| v.as_array_mut()) else {
        return Ok(false);
    };
    let mut changed = false;
    pre_arr.retain_mut(|entry| {
        let Some(hooks) = entry.get_mut("hooks").and_then(|v| v.as_array_mut()) else {
            return true;
        };
        let before = hooks.len();
        hooks.retain(|h| !is_fastsh_json_hook_item(kind, h));
        if hooks.len() == before {
            true
        } else {
            changed = true;
            !hooks.is_empty()
        }
    });
    if !changed {
        return Ok(false);
    }
    if kind == JsonHookKind::Zcode {
        if pre_arr.is_empty() {
            parent_obj.remove("PreToolUse");
        }
        if parent_obj.is_empty() {
            if let Some(hooks_obj) = json_get_obj_path_mut(&mut root_val, &["hooks"]) {
                if hooks_obj.keys().all(|k| k == "enabled" || k == "events") {
                    if let Some(obj) = root_val.as_object_mut() {
                        obj.remove("hooks");
                    }
                }
            }
        }
    }
    let _ = write_json_pretty(path, &root_val)?;
    Ok(true)
}

fn yaml_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn strip_marked_lines(
    content: &str,
    start_marker: &str,
    end_marker: &str,
) -> Result<(String, bool), String> {
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    let mut removed = false;
    let mut start_line: Option<usize> = None;
    let mut total_lines: usize = 0;
    for (idx, line) in strip_bom(content).lines().enumerate() {
        let line_no = idx + 1;
        total_lines = line_no;
        let trimmed = line.trim();
        if !inside && trimmed == start_marker {
            inside = true;
            removed = true;
            start_line = Some(line_no);
            continue;
        }
        if inside {
            if trimmed == end_marker {
                inside = false;
                start_line = None;
            }
            continue;
        }
        out.push(line);
    }
    if inside {
        let start_line = start_line.unwrap_or(1);
        return Err(format!(
            "unclosed marker block `{start_marker}` at line {start_line} without matching `{end_marker}` (lines {start_line}..={total_lines}) — file left untouched; remove fastsh lines starting at line {start_line} manually"
        ));
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    let mut joined = out.join("\n");
    if !joined.is_empty() {
        joined.push('\n');
    }
    Ok((joined, removed))
}

fn check_marked_block(
    path: &Path,
    start_marker: &str,
    end_marker: &str,
) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let existing = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let (_, removed) = strip_marked_lines(&existing, start_marker, end_marker)?;
    Ok(removed)
}

fn has_marked_block(path: &Path, start_marker: &str) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    strip_bom(&raw).lines().any(|l| l.trim() == start_marker)
}

fn strip_standalone_empty_yaml_array(content: &str) -> String {
    let non_comment: Vec<&str> = strip_bom(content)
        .lines()
        .map(str::trim)
        .filter(|t| !t.is_empty() && !t.starts_with('#'))
        .collect();
    if non_comment == ["[]"] {
        let mut kept: Vec<&str> = strip_bom(content)
            .lines()
            .filter(|line| line.trim() != "[]")
            .collect();
        while kept.last().is_some_and(|l| l.trim().is_empty()) {
            kept.pop();
        }
        let mut joined = kept.join("\n");
        if !joined.is_empty() {
            joined.push('\n');
        }
        joined
    } else {
        content.to_string()
    }
}

fn upsert_marked_block(
    path: &Path,
    start_marker: &str,
    end_marker: &str,
    inner_block: &str,
    policy: EmptyFilePolicy,
) -> Result<bool, String> {
    let existing = if path.is_file() {
        fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?
    } else {
        String::new()
    };
    let (mut base, _) = strip_marked_lines(&existing, start_marker, end_marker)?;
    let backed_up = ensure_backup(path)?;
    if policy == EmptyFilePolicy::YamlEmptyArray {
        base = strip_standalone_empty_yaml_array(&base);
    }
    if !base.is_empty() && !base.ends_with('\n') {
        base.push('\n');
    }
    if policy == EmptyFilePolicy::DeleteFile && !base.is_empty() {
        base.push('\n');
    }
    base.push_str(start_marker);
    base.push('\n');
    base.push_str(inner_block.trim_end_matches(&['\r', '\n'][..]));
    base.push('\n');
    base.push_str(end_marker);
    base.push('\n');
    atomic_write_text(path, &base)?;
    Ok(backed_up)
}

fn remove_marked_block(
    path: &Path,
    start_marker: &str,
    end_marker: &str,
    policy: EmptyFilePolicy,
) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let existing = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let (mut cleaned, removed) = strip_marked_lines(&existing, start_marker, end_marker)?;
    if !removed {
        return Ok(false);
    }
    let has_content = cleaned.lines().any(|line| {
        let t = line.trim();
        !t.is_empty() && (policy != EmptyFilePolicy::YamlEmptyArray || !t.starts_with('#'))
    });
    if policy == EmptyFilePolicy::DeleteFile && !has_content {
        fs::remove_file(path)
            .map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
        return Ok(true);
    }
    if policy == EmptyFilePolicy::YamlEmptyArray && !has_content {
        cleaned.push_str("[]\n");
    }
    let _ = ensure_backup(path)?;
    atomic_write_text(path, &cleaned)?;
    Ok(true)
}

fn dsh_cordis_has_fastsh(raw: &str) -> bool {
    let clean = strip_bom(raw);
    clean.lines().any(|l| {
        let t = l.trim();
        t == DSH_MCP_START || t == "- id: mcp-fastsh" || t == "id: mcp-fastsh"
    })
}

fn dsh_guard_path(cordis_patch_path: &Path) -> PathBuf {
    cordis_patch_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("fastsh-guard.mjs")
}

fn upsert_dsh_cordis_yaml(path: &Path, command: &Path, args: &[String]) -> Result<bool, String> {
    let mut inner = format!(
        "- insert:\n    - id: mcp-fastsh\n      name: '@deepseek-ai/dsh-mcp-client'\n      config:\n        serverName: fastsh\n        transport: stdio\n        command: {}\n        args:\n",
        yaml_single_quote(&command.to_string_lossy())
    );
    for arg in args {
        inner.push_str(&format!("          - {}\n", yaml_single_quote(arg)));
    }
    upsert_marked_block(
        path,
        DSH_MCP_START,
        DSH_MCP_END,
        &inner,
        EmptyFilePolicy::YamlEmptyArray,
    )
}

fn remove_dsh_cordis_yaml(path: &Path) -> Result<bool, String> {
    remove_marked_block(path, DSH_MCP_START, DSH_MCP_END, EmptyFilePolicy::YamlEmptyArray)
}

#[derive(Debug, Clone, Copy)]
struct StandaloneFileSpec {
    marker: Option<&'static str>,
    save_backup: bool,
}

enum StandaloneWriteOutcome {
    Written { backed_up: bool },
    SkippedUserOwned,
}

fn is_standalone_file_managed(path: &Path, marker: Option<&str>) -> bool {
    match marker {
        Some(m) => fs::read_to_string(path)
            .map(|raw| strip_bom(&raw).starts_with(m))
            .unwrap_or(false),
        None => path.is_file(),
    }
}

#[cfg(test)]
fn is_managed_file(path: &Path, marker: &str) -> bool {
    is_standalone_file_managed(path, Some(marker))
}

fn upsert_standalone_file(
    path: &Path,
    content: &str,
    spec: StandaloneFileSpec,
) -> Result<StandaloneWriteOutcome, String> {
    if path.is_file() && !is_standalone_file_managed(path, spec.marker) {
        return Ok(StandaloneWriteOutcome::SkippedUserOwned);
    }
    let backed_up = if spec.save_backup {
        ensure_backup(path)?
    } else {
        false
    };
    atomic_write_text(path, content)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(StandaloneWriteOutcome::Written { backed_up })
}

fn remove_standalone_file(path: &Path, marker: Option<&str>) -> Result<bool, String> {
    if !path.is_file() || !is_standalone_file_managed(path, marker) {
        return Ok(false);
    }
    fs::remove_file(path).map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
    Ok(true)
}

fn upsert_standalone_hook(
    path: &Path,
    marker: Option<&'static str>,
    content: &str,
    cordis_patch: Option<&Path>,
) -> Result<StandaloneWriteOutcome, String> {
    let outcome = upsert_standalone_file(
        path,
        content,
        StandaloneFileSpec {
            marker,
            save_backup: false,
        },
    )?;
    if matches!(outcome, StandaloneWriteOutcome::SkippedUserOwned) {
        return Ok(StandaloneWriteOutcome::SkippedUserOwned);
    }
    if let Some(cordis_path) = cordis_patch {
        let backed_up = upsert_marked_block(
            cordis_path,
            DSH_HOOK_START,
            DSH_HOOK_END,
            "- insert:\n    - id: fastsh-guard\n      name: './fastsh-guard.mjs'",
            EmptyFilePolicy::YamlEmptyArray,
        )?;
        return Ok(StandaloneWriteOutcome::Written { backed_up });
    }
    Ok(StandaloneWriteOutcome::Written { backed_up: false })
}

fn format_cordis_hook_error(cordis_path: &Path, guard_path: &Path, err: String) -> String {
    if err.contains("unclosed marker block") {
        let cordis_name = cordis_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("cordis.patch.yml");
        let guard_name = guard_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("fastsh-guard.mjs");
        format!(
            "{err}; {guard_name} was preserved to avoid breaking DSH's YAML import in {cordis_name} until those lines are removed manually"
        )
    } else {
        err
    }
}

fn remove_standalone_hook(
    path: &Path,
    marker: Option<&'static str>,
    cordis_patch: Option<&Path>,
) -> Result<bool, String> {
    let removed_yaml = if let Some(cordis_path) = cordis_patch {
        remove_marked_block(
            cordis_path,
            DSH_HOOK_START,
            DSH_HOOK_END,
            EmptyFilePolicy::YamlEmptyArray,
        )
        .map_err(|e| format_cordis_hook_error(cordis_path, path, e))?
    } else {
        false
    };
    let removed_file = remove_standalone_file(path, marker)?;
    Ok(removed_yaml || removed_file)
}

fn yaml_indent(line: &str) -> usize {
    line.bytes().take_while(|b| *b == b' ' || *b == b'\t').count()
}

fn is_yaml_content_line(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty() && !t.starts_with('#')
}

fn split_yaml_unquoted_comment(val: &str) -> (&str, Option<&str>) {
    let bytes = val.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut esc = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                    return (val[..i].trim_end(), Some(val[i..].trim_end()));
                }
                _ => {}
            }
        }
        i += 1;
    }
    (val.trim_end(), None)
}

fn split_yaml_key_val(trimmed: &str) -> Option<(&str, &str)> {
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed == "---"
        || trimmed == "..."
        || trimmed == "-"
        || trimmed.starts_with("- ")
    {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let (key, rest) = if bytes[0] == b'\'' {
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                break;
            }
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let after_q = trimmed[i + 1..].trim_start();
        let after_c = after_q.strip_prefix(':')?;
        (&trimmed[1..i], after_c)
    } else if bytes[0] == b'"' {
        let mut i = 1;
        let mut esc = false;
        while i < bytes.len() {
            if esc {
                esc = false;
            } else if bytes[i] == b'\\' {
                esc = true;
            } else if bytes[i] == b'"' {
                break;
            }
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let after_q = trimmed[i + 1..].trim_start();
        let after_c = after_q.strip_prefix(':')?;
        (&trimmed[1..i], after_c)
    } else {
        let colon = trimmed.find(':')?;
        let k = trimmed[..colon].trim_end();
        if k.is_empty() {
            return None;
        }
        (k, &trimmed[colon + 1..])
    };

    if !rest.is_empty() && !rest.as_bytes()[0].is_ascii_whitespace() {
        return None;
    }
    Some((key, rest.trim()))
}

struct YamlMapSection {
    header_idx: usize,
    header_comment: Option<String>,
    inline_flow_nonempty: bool,
    child_indent: usize,
    insert_at: usize,
    entry_span: Option<std::ops::Range<usize>>,
    has_other_entries: bool,
}

fn inspect_yaml_map_section(lines: &[String], section: &str, entry: &str) -> Option<YamlMapSection> {
    let mut header_idx = None;
    let mut header_comment = None;
    let mut inline_flow_nonempty = false;

    for (idx, line) in lines.iter().enumerate() {
        if !is_yaml_content_line(line) || yaml_indent(line) > 0 {
            continue;
        }
        if let Some((key, val)) = split_yaml_key_val(line.trim()) {
            if key == section {
                let (core, comment) = split_yaml_unquoted_comment(val);
                let core_trim = core.trim();
                let convertible_empty = core_trim.is_empty()
                    || core_trim == "{}"
                    || core_trim == "null"
                    || core_trim == "~";
                header_idx = Some(idx);
                header_comment = comment.map(str::to_string);
                inline_flow_nonempty = !convertible_empty;
                break;
            }
        }
    }

    let h_idx = header_idx?;
    let mut child_indent: Option<usize> = None;
    let mut last_section_content = h_idx;
    let mut entry_start: Option<usize> = None;
    let mut entry_last_content = 0usize;
    let mut in_target_entry = false;
    let mut has_other_entries = false;

    for (idx, line) in lines.iter().enumerate().skip(h_idx + 1) {
        if !is_yaml_content_line(line) {
            continue;
        }
        let ind = yaml_indent(line);
        if ind == 0 {
            break;
        }
        let ci = *child_indent.get_or_insert(ind);
        if in_target_entry {
            if ind > ci {
                entry_last_content = idx;
                last_section_content = idx;
                continue;
            }
            in_target_entry = false;
        }
        if ind <= ci {
            if let Some((k, _)) = split_yaml_key_val(line.trim()) {
                if k == entry && entry_start.is_none() {
                    entry_start = Some(idx);
                    entry_last_content = idx;
                    in_target_entry = true;
                } else {
                    has_other_entries = true;
                }
            }
        }
        last_section_content = idx;
    }

    Some(YamlMapSection {
        header_idx: h_idx,
        header_comment,
        inline_flow_nonempty,
        child_indent: child_indent.unwrap_or(2),
        insert_at: last_section_content + 1,
        entry_span: entry_start.map(|s| s..entry_last_content + 1),
        has_other_entries,
    })
}

fn has_yaml_map_entry(raw: &str, section: &str, entry: &str) -> bool {
    let lines: Vec<String> = strip_bom(raw).lines().map(str::to_string).collect();
    inspect_yaml_map_section(&lines, section, entry).is_some_and(|s| s.entry_span.is_some())
}

fn format_yaml_block(child_indent: usize, entry: &str, command: &Path, args: &[String]) -> [String; 3] {
    let pad = " ".repeat(child_indent);
    let sub_pad = " ".repeat(child_indent + 2);
    let args_str = args
        .iter()
        .map(|a| yaml_single_quote(a))
        .collect::<Vec<_>>()
        .join(", ");
    [
        format!("{pad}{entry}:"),
        format!("{sub_pad}command: {}", yaml_single_quote(&command.to_string_lossy())),
        format!("{sub_pad}args: [{args_str}]"),
    ]
}

fn write_yaml_lines(path: &Path, lines: &[String]) -> Result<(), String> {
    let mut final_txt = lines.join("\n");
    if !final_txt.is_empty() {
        final_txt.push('\n');
    }
    atomic_write_text(path, &final_txt)
}

fn upsert_yaml_map_entry(
    path: &Path,
    section: &str,
    entry: &str,
    command: &Path,
    args: &[String],
) -> Result<bool, String> {
    let existing = if path.is_file() {
        fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?
    } else {
        String::new()
    };
    let mut lines: Vec<String> = strip_bom(&existing).lines().map(str::to_string).collect();
    let inspected = inspect_yaml_map_section(&lines, section, entry);

    if let Some(sec) = inspected {
        if sec.inline_flow_nonempty {
            return Err(format!(
                "unsupported non-empty inline YAML mapping under `{section}:` (expand to block YAML first)"
            ));
        }
        let block = format_yaml_block(sec.child_indent, entry, command, args);
        let comment_suffix = sec
            .header_comment
            .as_deref()
            .map(|c| format!(" {c}"))
            .unwrap_or_default();
        lines[sec.header_idx] = format!("{section}:{comment_suffix}");
        if let Some(span) = sec.entry_span {
            lines.splice(span, block);
        } else {
            lines.splice(sec.insert_at..sec.insert_at, block);
        }
    } else {
        while lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.pop();
        }
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push(format!("{section}:"));
        lines.extend(format_yaml_block(2, entry, command, args));
    }

    let backed_up = ensure_backup(path)?;
    write_yaml_lines(path, &lines)?;
    Ok(backed_up)
}

fn remove_yaml_map_entry(path: &Path, section: &str, entry: &str) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let mut lines: Vec<String> = strip_bom(&raw).lines().map(str::to_string).collect();
    let Some(sec) = inspect_yaml_map_section(&lines, section, entry) else {
        return Ok(false);
    };
    let Some(span) = sec.entry_span else {
        return Ok(false);
    };
    lines.drain(span);
    if !sec.has_other_entries {
        let comment_suffix = sec
            .header_comment
            .as_deref()
            .map(|c| format!(" {c}"))
            .unwrap_or_default();
        lines[sec.header_idx] = format!("{section}: {{}}{comment_suffix}");
    }
    let _ = ensure_backup(path)?;
    write_yaml_lines(path, &lines)?;
    Ok(true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CodexSection {
    Root,
    Other,
    McpServers,
    FastshMain,
    FastshSubtable,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum MultilineDelim {
    #[default]
    None,
    BasicTriple,
    LiteralTriple,
}

#[derive(Default)]
struct TomlScanState {
    multiline: MultilineDelim,
    bracket_depth: i32,
}

fn update_toml_scan_state(line: &str, state: &mut TomlScanState) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut esc = false;

    while i < bytes.len() {
        match state.multiline {
            MultilineDelim::BasicTriple => {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i..].starts_with(b"\"\"\"") {
                    state.multiline = MultilineDelim::None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            MultilineDelim::LiteralTriple => {
                if bytes[i..].starts_with(b"'''") {
                    state.multiline = MultilineDelim::None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            MultilineDelim::None => {}
        }

        if in_double {
            if esc {
                esc = false;
            } else if bytes[i] == b'\\' {
                esc = true;
            } else if bytes[i] == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if bytes[i] == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'#' {
            break;
        } else if bytes[i..].starts_with(b"\"\"\"") {
            state.multiline = MultilineDelim::BasicTriple;
            i += 3;
        } else if bytes[i..].starts_with(b"'''") {
            state.multiline = MultilineDelim::LiteralTriple;
            i += 3;
        } else if bytes[i] == b'"' {
            in_double = true;
            i += 1;
        } else if bytes[i] == b'\'' {
            in_single = true;
            i += 1;
        } else {
            match bytes[i] {
                b'[' | b'{' => state.bracket_depth += 1,
                b']' | b'}' => state.bracket_depth = (state.bracket_depth - 1).max(0),
                _ => {}
            }
            i += 1;
        }
    }
}

fn parse_toml_header_segments(header: &str) -> Vec<String> {
    let mut segs = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut esc = false;
    for ch in header.chars() {
        if let Some(q) = quote {
            if q == '"' && esc {
                cur.push(ch);
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '.' {
            segs.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let last = cur.trim().to_string();
    if !last.is_empty() {
        segs.push(last);
    }
    segs
}

fn parse_toml_section_header(line: &str) -> Option<CodexSection> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    let (is_array, rest) = if let Some(r) = trimmed.strip_prefix("[[") {
        (true, r)
    } else {
        (false, &trimmed[1..])
    };
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut close_idx = None;
    let bytes = rest.as_bytes();
    for (idx, ch) in rest.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == ']' {
            if is_array {
                if bytes.get(idx + 1) == Some(&b']') {
                    close_idx = Some(idx);
                    break;
                }
            } else {
                close_idx = Some(idx);
                break;
            }
        }
    }
    let end = close_idx?;
    let segs = parse_toml_header_segments(&rest[..end]);
    if segs.len() == 1 && segs[0] == "mcp_servers" && !is_array {
        Some(CodexSection::McpServers)
    } else if segs.len() == 2 && segs[0] == "mcp_servers" && segs[1] == "fastsh" && !is_array {
        Some(CodexSection::FastshMain)
    } else if segs.len() > 2 && segs[0] == "mcp_servers" && segs[1] == "fastsh" {
        Some(CodexSection::FastshSubtable)
    } else {
        Some(CodexSection::Other)
    }
}

fn split_toml_key_val_rhs(line: &str) -> Option<(Vec<String>, &str)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
        return None;
    }
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut eq_idx = None;
    for (idx, ch) in trimmed.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '=' {
            eq_idx = Some(idx);
            break;
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '#' {
            return None;
        }
    }
    let eq = eq_idx?;
    let lhs = trimmed[..eq].trim();
    if lhs.is_empty() {
        return None;
    }
    let segs = parse_toml_header_segments(lhs);
    (!segs.is_empty()).then_some((segs, trimmed[eq + 1..].trim_start()))
}

fn toml_key_segments(line: &str) -> Option<Vec<String>> {
    split_toml_key_val_rhs(line).map(|(segs, _)| segs)
}

enum TomlInlineTable<'a> {
    Empty { comment: Option<&'a str> },
    NonEmpty,
}

fn inspect_toml_inline_table(rhs: &str) -> Option<TomlInlineTable<'_>> {
    let r = rhs.trim_start();
    if !r.starts_with('{') {
        return None;
    }
    let bytes = r.as_bytes();
    let mut i = 1usize;
    let mut depth = 1i32;
    let mut quote: Option<u8> = None;
    let mut esc = false;
    let mut close_idx = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && esc {
                esc = false;
            } else if q == b'"' && b == b'\\' {
                esc = true;
            } else if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        close_idx = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    let Some(end) = close_idx else {
        return Some(TomlInlineTable::NonEmpty);
    };
    let inside = r[1..end].trim();
    if inside.is_empty() {
        let rest = r[end + 1..].trim();
        let comment = if rest.is_empty() {
            None
        } else if rest.starts_with('#') {
            Some(rest)
        } else {
            return Some(TomlInlineTable::NonEmpty);
        };
        Some(TomlInlineTable::Empty { comment })
    } else {
        Some(TomlInlineTable::NonEmpty)
    }
}

fn toml_inline_table_has_key(rhs: &str, target: &str) -> bool {
    let r = rhs.trim_start();
    let Some(inner) = r.strip_prefix('{') else {
        return false;
    };
    // Scan top-level comma-separated entries inside `{ ... }`
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut esc = false;
    let mut entry_start = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && esc {
                esc = false;
            } else if q == b'"' && b == b'\\' {
                esc = true;
            } else if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'{' | b'[' => depth += 1,
                b']' => depth = (depth - 1).max(0),
                b'}' => {
                    if depth == 0 {
                        if let Some((segs, _)) = split_toml_key_val_rhs(&inner[entry_start..i]) {
                            if segs.first().map(String::as_str) == Some(target) {
                                return true;
                            }
                        }
                        return false;
                    }
                    depth -= 1;
                }
                b',' if depth == 0 => {
                    if let Some((segs, _)) = split_toml_key_val_rhs(&inner[entry_start..i]) {
                        if segs.first().map(String::as_str) == Some(target) {
                            return true;
                        }
                    }
                    entry_start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if let Some((segs, _)) = split_toml_key_val_rhs(&inner[entry_start..]) {
        return segs.first().map(String::as_str) == Some(target);
    }
    false
}

fn is_codex_fastsh_key(section: CodexSection, segs: &[String]) -> bool {
    match section {
        CodexSection::McpServers => segs.first().map(String::as_str) == Some("fastsh"),
        CodexSection::Root => segs.len() >= 2 && segs[0] == "mcp_servers" && segs[1] == "fastsh",
        _ => false,
    }
}

fn has_codex_fastsh_section(toml: &str) -> bool {
    let clean = strip_bom(toml);
    let mut scan = TomlScanState::default();
    let mut section = CodexSection::Root;
    for line in clean.lines() {
        if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
            if let Some(sec) = parse_toml_section_header(line) {
                section = sec;
                if matches!(sec, CodexSection::FastshMain | CodexSection::FastshSubtable) {
                    return true;
                }
            } else if let Some((segs, rhs)) = split_toml_key_val_rhs(line) {
                if is_codex_fastsh_key(section, &segs) {
                    return true;
                }
                if section == CodexSection::Root
                    && segs.len() == 1
                    && segs[0] == "mcp_servers"
                    && toml_inline_table_has_key(rhs, "fastsh")
                {
                    return true;
                }
            }
        }
        update_toml_scan_state(line, &mut scan);
    }
    false
}

fn strip_codex_fastsh_section(toml: &str) -> (String, bool) {
    let clean = strip_bom(toml);
    let mut kept = Vec::new();
    let mut section = CodexSection::Root;
    let mut scan = TomlScanState::default();
    let mut skipping_stmt = false;
    let mut removed = false;

    for line in clean.lines() {
        if skipping_stmt {
            update_toml_scan_state(line, &mut scan);
            if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
                skipping_stmt = false;
            }
            continue;
        }
        if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
            if let Some(sec) = parse_toml_section_header(line) {
                section = sec;
                if matches!(sec, CodexSection::FastshMain | CodexSection::FastshSubtable) {
                    removed = true;
                    continue;
                }
            } else if toml_key_segments(line).is_some_and(|segs| is_codex_fastsh_key(section, &segs)) {
                removed = true;
                update_toml_scan_state(line, &mut scan);
                if scan.multiline != MultilineDelim::None || scan.bracket_depth > 0 {
                    skipping_stmt = true;
                }
                continue;
            }
        }
        if !matches!(section, CodexSection::FastshMain | CodexSection::FastshSubtable) {
            kept.push(line);
        }
        update_toml_scan_state(line, &mut scan);
    }

    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }
    let mut res = kept.join("\n");
    if !res.is_empty() {
        res.push('\n');
    }
    (res, removed)
}

fn toml_string(s: &str) -> String {
    if !s.contains('\'') && !s.chars().any(|c| c < ' ') {
        format!("'{s}'")
    } else {
        let mut out = String::with_capacity(s.len() + 4);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
}

fn upsert_codex_toml_config(path: &Path, command: &Path, args: &[String]) -> Result<bool, String> {
    let existing = if path.is_file() {
        fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?
    } else {
        String::new()
    };
    let clean = strip_bom(&existing);

    let cmd_str = toml_string(&command.to_string_lossy());
    let args_str = args
        .iter()
        .map(|a| toml_string(a))
        .collect::<Vec<_>>()
        .join(", ");
    let cmd_line = format!("command = {cmd_str}");
    let args_line = format!("args = [{args_str}]");

    let mut out_lines: Vec<String> = Vec::new();
    let mut section = CodexSection::Root;
    let mut scan = TomlScanState::default();
    let mut skipping_stmt = false;
    let mut found_main = false;
    let mut emitted_main_keys = false;

    for line in clean.lines() {
        if skipping_stmt {
            update_toml_scan_state(line, &mut scan);
            if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
                skipping_stmt = false;
            }
            continue;
        }
        if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
            if let Some(sec) = parse_toml_section_header(line) {
                section = sec;
                out_lines.push(line.to_string());
                if sec == CodexSection::FastshMain {
                    found_main = true;
                    emitted_main_keys = true;
                    out_lines.push(cmd_line.clone());
                    out_lines.push(args_line.clone());
                }
                update_toml_scan_state(line, &mut scan);
                continue;
            }
            if let Some((segs, rhs)) = split_toml_key_val_rhs(line) {
                if section == CodexSection::Root && segs.len() == 1 && segs[0] == "mcp_servers" {
                    match inspect_toml_inline_table(rhs) {
                        Some(TomlInlineTable::Empty { comment }) => {
                            if let Some(c) = comment {
                                out_lines.push(c.to_string());
                            }
                            update_toml_scan_state(line, &mut scan);
                            continue;
                        }
                        Some(TomlInlineTable::NonEmpty) => {
                            return Err("unsupported non-empty inline TOML table `mcp_servers = {...}` (expand to `[mcp_servers.<name>]` table first)".to_string());
                        }
                        None => {}
                    }
                }
                if is_codex_fastsh_key(section, &segs) {
                    update_toml_scan_state(line, &mut scan);
                    if scan.multiline != MultilineDelim::None || scan.bracket_depth > 0 {
                        skipping_stmt = true;
                    }
                    continue;
                }
                if section == CodexSection::FastshMain
                    && segs.len() == 1
                    && matches!(segs[0].as_str(), "command" | "args")
                {
                    update_toml_scan_state(line, &mut scan);
                    if scan.multiline != MultilineDelim::None || scan.bracket_depth > 0 {
                        skipping_stmt = true;
                    }
                    continue;
                }
            }
        }
        out_lines.push(line.to_string());
        update_toml_scan_state(line, &mut scan);
    }

    if !found_main || !emitted_main_keys {
        while out_lines.last().is_some_and(|l| l.trim().is_empty()) {
            out_lines.pop();
        }
        if !out_lines.is_empty() {
            out_lines.push(String::new());
        }
        out_lines.push("[mcp_servers.fastsh]".to_string());
        out_lines.push(cmd_line);
        out_lines.push(args_line);
    }

    let mut final_txt = out_lines.join("\n");
    if !final_txt.is_empty() {
        final_txt.push('\n');
    }

    let backed_up = ensure_backup(path)?;
    atomic_write_text(path, &final_txt)?;
    Ok(backed_up)
}

fn remove_codex_toml_config(path: &Path) -> Result<bool, String> {
    let existing = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let (cleaned, removed) = strip_codex_fastsh_section(&existing);
    if !removed {
        if has_codex_fastsh_section(&existing) {
            return Err("unsupported non-empty inline TOML table `mcp_servers = {...}` (remove `fastsh` manually)".to_string());
        }
        return Ok(false);
    }
    let _ = ensure_backup(path)?;
    atomic_write_text(path, &cleaned)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_homes(tag: &str) -> (PathBuf, HomePaths) {
        let base = std::env::temp_dir().join(format!(
            "fastsh_install_test_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let up = base.join("profile");
        let app = base.join("roaming");
        let loc = base.join("local");
        fs::create_dir_all(&up).unwrap();
        fs::create_dir_all(&app).unwrap();
        fs::create_dir_all(&loc).unwrap();
        (
            base,
            HomePaths {
                xdg_config: up.join(".config"),
                codex_home: up.join(".codex"),
                claude_json_dir: up.clone(),
                claude_config_dir: up.join(".claude"),
                user_profile: up,
                appdata: app,
                local_appdata: loc.clone(),
                hermes_home: loc.join("hermes"),
                pi_agent_home: loc.join("pi").join("agent"),
                omp_agent_home: loc.join("omp").join("agent"),
                dsh_profile: None,
            },
        )
    }

    #[test]
    fn install_dry_run_makes_zero_modifications() {
        let (base, homes) = temp_homes("dry");
        let agy_dir = homes.user_profile.join(".gemini").join("antigravity");
        fs::create_dir_all(&agy_dir).unwrap();
        let agy_cfg = agy_dir.join("mcp_config.json");
        let orig = r#"{"mcpServers":{"Roblox_Studio":{"command":"cmd.exe"}}}"#;
        fs::write(&agy_cfg, orig).unwrap();

        let src_exe = std::env::current_exe().unwrap();
        let out = run_install_with_paths(&homes, &src_exe, true, None).unwrap();
        assert!(out.contains("dry-run"));
        assert!(out.contains("Antigravity"));
        assert!(!homes.local_appdata.join("fastsh").join("fastsh.exe").exists());
        assert_eq!(fs::read_to_string(&agy_cfg).unwrap(), orig);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_and_uninstall_roundtrip_preserves_other_servers_and_comments() {
        let (base, homes) = temp_homes("roundtrip");

        // Setup Antigravity (.gemini/config/mcp_config.json), Claude Code, Cursor, Codex
        let agy_dir = homes.user_profile.join(".gemini").join("config");
        fs::create_dir_all(&agy_dir).unwrap();
        let agy_cfg = agy_dir.join("mcp_config.json");
        fs::write(
            &agy_cfg,
            r#"{"mcpServers":{"Roblox_Studio":{"command":"cmd.exe","args":["/c","mcp.bat"]}}}"#,
        )
        .unwrap();

        let claude_cfg = homes.user_profile.join(".claude.json");
        fs::write(&claude_cfg, r#"{"numStartups":5}"#).unwrap();

        let cursor_dir = homes.user_profile.join(".cursor");
        fs::create_dir_all(&cursor_dir).unwrap();

        let codex_dir = homes.user_profile.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(
            &codex_cfg,
            "# User comment\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = 'other.exe'\n",
        )
        .unwrap();

        let fake_root = base.join("allowed_root");
        fs::create_dir_all(&fake_root).unwrap();
        let root_str = fake_root.to_string_lossy().into_owned();
        let src_exe = std::env::current_exe().unwrap();

        let out = run_install_with_paths(&homes, &src_exe, false, Some(&root_str)).unwrap();
        assert!(out.contains("Antigravity"));
        assert!(out.contains("Claude Code"));
        assert!(out.contains("Cursor"));
        assert!(out.contains("Codex CLI"));
        assert!(homes.local_appdata.join("fastsh").join("fastsh.exe").is_file());

        // Check backup created and Roblox_Studio preserved
        assert!(agy_dir.join("mcp_config.json.fastsh.bak").is_file());
        let agy_json: Value = serde_json::from_str(&fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        assert!(agy_json["mcpServers"]["Roblox_Studio"].is_object());
        assert_eq!(agy_json["mcpServers"]["fastsh"]["args"][0], "mcp");
        assert_eq!(agy_json["mcpServers"]["fastsh"]["args"][1], "--root");
        assert_eq!(agy_json["mcpServers"]["fastsh"]["args"][2], root_str);

        // Check Claude Code kept numStartups
        let claude_json: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert_eq!(claude_json["numStartups"], 5);
        assert!(claude_json["mcpServers"]["fastsh"].is_object());

        // Check Codex preserved comment + other server
        let codex_txt = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_txt.contains("# User comment"));
        assert!(codex_txt.contains("[mcp_servers.other]"));
        assert!(codex_txt.contains("[mcp_servers.fastsh]"));

        // Uninstall removes ONLY fastsh
        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("removed fastsh"));

        let agy_after: Value = serde_json::from_str(&fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        assert!(agy_after["mcpServers"]["Roblox_Studio"].is_object());
        assert!(agy_after["mcpServers"].get("fastsh").is_none());

        let codex_after = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_after.contains("# User comment"));
        assert!(codex_after.contains("[mcp_servers.other]"));
        assert!(!codex_after.contains("[mcp_servers.fastsh]"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn handles_utf8_bom_subkeys_codex_multiline_and_rule_cleanup() {
        let (base, homes) = temp_homes("bom_subkeys");

        let claude_cfg = homes.user_profile.join(".claude.json");
        fs::write(
            &claude_cfg,
            "\u{FEFF}{\"mcpServers\":{\"fastsh\":{\"command\":\"old.exe\",\"args\":[\"mcp\"],\"env\":{\"CUSTOM\":\"1\"}}}}",
        )
        .unwrap();

        let codex_dir = homes.user_profile.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(
            &codex_cfg,
            "\u{FEFF}desc = \"\"\"\n[mcp_servers.fastsh]\n\"\"\"\n\n[mcp_servers.fastsh]\ncommand = 'old'\nargs = [\n  'mcp',\n]\ntool_timeout_sec = 90\n\n[mcp_servers.fastsh.env]\nFOO = 'bar'\n",
        )
        .unwrap();

        let agy_dir = homes.user_profile.join(".gemini").join("config");
        let agy_ide_dir = homes.user_profile.join(".gemini").join("antigravity");
        fs::create_dir_all(&agy_dir).unwrap();
        fs::create_dir_all(&agy_ide_dir).unwrap();
        fs::write(agy_dir.join("mcp_config.json"), "{}").unwrap();

        let src_exe = std::env::current_exe().unwrap();
        let out = run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        assert!(out.contains("fastsh.md"));

        // Subkey `env` in JSON fastsh entry must be preserved
        let cj: Value = serde_json::from_str(strip_bom(&fs::read_to_string(&claude_cfg).unwrap())).unwrap();
        assert_eq!(cj["mcpServers"]["fastsh"]["env"]["CUSTOM"], "1");

        // Codex multiline desc kept, tool_timeout_sec kept, and [mcp_servers.fastsh.env] kept
        let codex_txt = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_txt.contains("tool_timeout_sec = 90"));
        assert!(codex_txt.contains("[mcp_servers.fastsh.env]"));
        assert!(codex_txt.contains("FOO = 'bar'"));
        assert!(codex_txt.contains("desc = \"\"\""));

        let claude_rule = homes.user_profile.join(".claude").join("rules").join("fastsh.md");
        let agy_config_rule = agy_dir.join("rules").join("fastsh.md");
        let agy_rule = agy_ide_dir.join("global_workflows").join("fastsh.md");
        assert!(claude_rule.is_file());
        assert!(agy_config_rule.is_file());
        assert!(agy_rule.is_file());

        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("removed"));
        assert!(!claude_rule.exists());
        assert!(!agy_config_rule.exists());
        assert!(!agy_rule.exists());
        let codex_after = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_after.contains("desc = \"\"\""));
        assert!(!codex_after.contains("[mcp_servers.fastsh.env]"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pre_tool_use_hook_blocks_normal_cmds_and_allows_escape_hatches() {
        let (base, homes) = temp_homes("hook_eval");
        let agy_cfg_dir = homes.user_profile.join(".gemini").join("config");
        fs::create_dir_all(&agy_cfg_dir).unwrap();
        let exe = std::env::current_exe().unwrap();
        upsert_json_servers(
            &agy_cfg_dir.join("mcp_config.json"),
            &["mcpServers"],
            JsonServerShape::Standard,
            None,
            &exe,
            &["mcp".into()],
        )
        .unwrap();
        upsert_json_servers(
            &homes.user_profile.join(".claude.json"),
            &["mcpServers"],
            JsonServerShape::Standard,
            None,
            &exe,
            &["mcp".into()],
        )
        .unwrap();

        let agy_deny = evaluate_pre_tool_use_hook_with_homes(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git status"}}}"#,
            Some(&homes),
        );
        let agy_deny_v: Value = serde_json::from_str(&agy_deny).unwrap();
        assert_eq!(agy_deny_v["decision"], "deny");

        let agy_allow_shell = evaluate_pre_tool_use_hook_with_homes(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git push # allow-shell"}}}"#,
            Some(&homes),
        );
        assert_eq!(agy_allow_shell, r#"{"decision":"ask"}"#);

        let agy_daemon = evaluate_pre_tool_use_hook_with_homes(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"npm run dev","IsDaemon":true}}}"#,
            Some(&homes),
        );
        assert_eq!(agy_daemon, r#"{"decision":"ask"}"#);

        let agy_env = evaluate_pre_tool_use_hook_with_homes(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"echo $ANTIGRAVITY_FOO"}}}"#,
            Some(&homes),
        );
        assert_eq!(agy_env, r#"{"decision":"ask"}"#);

        let agy_self = evaluate_pre_tool_use_hook_with_homes(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":".\\fastsh.exe install --with-rules"}}}"#,
            Some(&homes),
        );
        assert_eq!(agy_self, r#"{"decision":"ask"}"#);

        let agy_other = evaluate_pre_tool_use_hook_with_homes(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"view_file","args":{"AbsolutePath":"C:\\foo"}}}"#,
            Some(&homes),
        );
        assert_eq!(agy_other, r#"{"decision":"ask"}"#);

        assert_eq!(
            evaluate_pre_tool_use_hook_with_homes(
                HookHost::Antigravity,
                "not valid json",
                Some(&homes),
            ),
            r#"{"decision":"ask"}"#
        );

        let cc_deny = evaluate_pre_tool_use_hook_with_homes(
            HookHost::ClaudeCode,
            r#"{"tool_name":"Bash","tool_input":{"command":"ls -la"}}"#,
            Some(&homes),
        );
        let cc_deny_v: Value = serde_json::from_str(&cc_deny).unwrap();
        assert_eq!(cc_deny_v["hookSpecificOutput"]["permissionDecision"], "deny");

        let cc_allow = evaluate_pre_tool_use_hook_with_homes(
            HookHost::ClaudeCode,
            r#"{"tool_name":"Bash","tool_input":{"command":"fastsh install --with-rules"}}"#,
            Some(&homes),
        );
        assert_eq!(cc_allow, "{}");
        assert_eq!(
            evaluate_pre_tool_use_hook_with_homes(HookHost::ClaudeCode, "", Some(&homes)),
            "{}"
        );

        // Fail open when MCP is NOT configured (or homes missing)
        let (empty_base, empty_homes) = temp_homes("hook_unconfigured");
        assert_eq!(
            evaluate_pre_tool_use_hook_with_homes(
                HookHost::Antigravity,
                r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git status"}}}"#,
                Some(&empty_homes),
            ),
            r#"{"decision":"ask"}"#
        );
        assert_eq!(
            evaluate_pre_tool_use_hook_with_homes(
                HookHost::ClaudeCode,
                r#"{"tool_name":"Bash","tool_input":{"command":"ls -la"}}"#,
                Some(&empty_homes),
            ),
            "{}"
        );
        assert_eq!(
            evaluate_pre_tool_use_hook_with_homes(
                HookHost::Zcode,
                r#"{"toolName":"Bash","toolInput":{"command":"dir"}}"#,
                None,
            ),
            "{}"
        );

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&empty_base);
    }

    #[test]
    fn install_with_rules_writes_always_on_rules_and_hooks_and_uninstall_cleans_only_fastsh() {
        let (base, homes) = temp_homes("hooks_roundtrip");
        let agy_cfg_dir = homes.user_profile.join(".gemini").join("config");
        let claude_dir = homes.user_profile.join(".claude");
        fs::create_dir_all(&agy_cfg_dir).unwrap();
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(agy_cfg_dir.join("mcp_config.json"), "{}").unwrap();
        fs::write(homes.user_profile.join(".claude.json"), "{}").unwrap();

        let agy_hooks_path = agy_cfg_dir.join("hooks.json");
        fs::write(
            &agy_hooks_path,
            r#"{"user-lint":{"PostToolUse":[{"matcher":"run_command","hooks":[{"type":"command","command":"echo ok"}]}]}}"#,
        )
        .unwrap();

        let cc_settings_path = claude_dir.join("settings.json");
        fs::write(
            &cc_settings_path,
            r#"{"model":"sonnet","hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"user-check.sh"}]}]}}"#,
        )
        .unwrap();

        let src_exe = std::env::current_exe().unwrap();

        // --no-hooks skips hook files cleanly
        let no_hooks_out =
            run_install_with_opts(&homes, &src_exe, false, None, true, true).unwrap();
        assert!(!no_hooks_out.contains("Enforcement Hooks:"));
        let agy_hooks_before: Value =
            serde_json::from_str(&fs::read_to_string(&agy_hooks_path).unwrap()).unwrap();
        assert!(agy_hooks_before.get("fastsh-enforce").is_none());

        // Full --with-rules writes always_on rules and hooks while preserving existing hooks
        let out = run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        assert!(out.contains("Enforcement Hooks:"));

        let agy_rule = fs::read_to_string(agy_cfg_dir.join("rules").join("fastsh.md")).unwrap();
        assert!(agy_rule.contains("trigger: always_on"));

        let agy_hooks: Value =
            serde_json::from_str(&fs::read_to_string(&agy_hooks_path).unwrap()).unwrap();
        assert!(agy_hooks.get("user-lint").is_some());
        assert_eq!(
            agy_hooks["fastsh-enforce"]["PreToolUse"][0]["matcher"],
            "run_command"
        );
        let agy_cmd = agy_hooks["fastsh-enforce"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert!(agy_cmd.contains("hook antigravity"));
        assert!(!agy_cmd.to_ascii_lowercase().contains("if exist"), "{agy_cmd}");

        let cc_settings: Value =
            serde_json::from_str(&fs::read_to_string(&cc_settings_path).unwrap()).unwrap();
        assert_eq!(cc_settings["model"], "sonnet");
        let pre_arr = cc_settings["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre_arr.len(), 2);

        // Uninstall strips ONLY fastsh rules & hooks
        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("Enforcement Hooks:"));

        let agy_after: Value =
            serde_json::from_str(&fs::read_to_string(&agy_hooks_path).unwrap()).unwrap();
        assert!(agy_after.get("user-lint").is_some());
        assert!(agy_after.get("fastsh-enforce").is_none());

        let cc_after: Value =
            serde_json::from_str(&fs::read_to_string(&cc_settings_path).unwrap()).unwrap();
        assert_eq!(cc_after["model"], "sonnet");
        let cc_pre_after = cc_after["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(cc_pre_after.len(), 1);
        assert_eq!(cc_pre_after[0]["matcher"], "Edit");

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn install_and_uninstall_manages_start_menu_shortcut() {
        let (base, homes) = temp_homes("shortcut");
        let src_exe = std::env::current_exe().unwrap();
        let lnk = start_menu_shortcut_path(&homes);

        let dry = run_install_with_paths(&homes, &src_exe, true, None).unwrap();
        assert!(dry.contains("Start Menu: would create"));
        assert!(!lnk.exists());

        let inst = run_install_with_paths(&homes, &src_exe, false, None).unwrap();
        assert!(inst.contains("Start Menu: created ->"));
        assert!(lnk.is_file());
        let bytes = fs::read(&lnk).unwrap();
        assert!(bytes.len() > 100);
        assert_eq!(&bytes[0..4], &[0x4C, 0x00, 0x00, 0x00]);

        let un_dry = run_uninstall_with_paths(&homes, true).unwrap();
        assert!(un_dry.contains("Start Menu:"));
        assert!(un_dry.contains("would remove"));
        assert!(lnk.is_file());

        let un = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(un.contains("Start Menu:"));
        assert!(un.contains("removed"));
        assert!(!lnk.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn codex_dotted_keys_claude_shared_matcher_and_no_phantom_agy_config() {
        let (base, homes) = temp_homes("dotted_and_hooks");
        let codex_dir = homes.user_profile.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(
            &codex_cfg,
            "mcp_servers.fastsh.command = 'root-old.exe'\n\n[mcp_servers]\nfastsh.command = 'table-old.exe'\nfastsh.args = ['mcp']\nother = { command = 'keep' }\n",
        )
        .unwrap();

        let claude_dir = homes.user_profile.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(homes.user_profile.join(".claude.json"), "{}").unwrap();
        let cc_settings = claude_dir.join("settings.json");
        fs::write(
            &cc_settings,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"my-custom-guard.sh"},{"type":"command","command":"\"C:/old/fastsh.exe\" hook claude-code"}]}]}}"#,
        )
        .unwrap();

        // Antigravity IDE-only machine (no ~/.gemini/config/mcp_config.json)
        let agy_ide_dir = homes.user_profile.join(".gemini").join("antigravity");
        fs::create_dir_all(&agy_ide_dir).unwrap();
        fs::write(agy_ide_dir.join("mcp_config.json"), "{}").unwrap();

        let src_exe = std::env::current_exe().unwrap();
        run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        // Second install after --with-rules created ~/.gemini/config/{rules,hooks.json}
        run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();

        assert!(
            !homes.user_profile.join(".gemini").join("config").join("mcp_config.json").exists(),
            "IDE-only install must not create phantom ~/.gemini/config/mcp_config.json"
        );

        let codex_after_inst = fs::read_to_string(&codex_cfg).unwrap();
        assert!(!codex_after_inst.contains("root-old.exe"));
        assert!(!codex_after_inst.contains("table-old.exe"));
        assert!(codex_after_inst.contains("other = { command = 'keep' }"));
        assert_eq!(codex_after_inst.matches("[mcp_servers.fastsh]").count(), 1);

        let cc_val: Value = serde_json::from_str(&fs::read_to_string(&cc_settings).unwrap()).unwrap();
        let hooks_arr = cc_val["hooks"]["PreToolUse"][0]["hooks"].as_array().unwrap();
        assert_eq!(hooks_arr.len(), 2, "custom sibling hook must stay preserved");
        assert!(hooks_arr.iter().any(|h| h["command"] == "my-custom-guard.sh"));
        assert!(hooks_arr.iter().any(|h| h["command"].as_str().unwrap_or("").contains("hook claude-code")));

        run_uninstall_with_paths(&homes, false).unwrap();
        let codex_after_un = fs::read_to_string(&codex_cfg).unwrap();
        assert!(!codex_after_un.contains("fastsh"));
        assert!(codex_after_un.contains("other = { command = 'keep' }"));

        let cc_after_un: Value = serde_json::from_str(&fs::read_to_string(&cc_settings).unwrap()).unwrap();
        let pre_after_un = cc_after_un["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre_after_un.len(), 1);
        assert_eq!(pre_after_un[0]["hooks"].as_array().unwrap().len(), 1);
        assert_eq!(pre_after_un[0]["hooks"][0]["command"], "my-custom-guard.sh");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn zcode_and_dsh_install_uninstall_roundtrip() {
        let (base, homes) = temp_homes("zcode_dsh_roundtrip");

        // Setup ZCode with sibling server, custom env, sibling hook, and user rules.
        let zcode_dir = homes.user_profile.join(".zcode");
        let zcode_cli = zcode_dir.join("cli");
        fs::create_dir_all(&zcode_cli).unwrap();
        let zcode_cfg = zcode_cli.join("config.json");
        fs::write(
            &zcode_cfg,
            r#"{"theme":"dark","mcp":{"servers":{"other":{"type":"stdio","command":"node","enabled":true},"fastsh":{"env":{"FOO":"bar"}}}},"hooks":{"PreToolUse":[],"events":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"process","command":"user-check"}]}]}}}"#,
        )
        .unwrap();
        let zcode_rules = zcode_dir.join("AGENTS.md");
        fs::write(&zcode_rules, "# User ZCode Rules\nKeep clean.\n").unwrap();

        // Setup DSH with web ([]), tui (comments + !!js), and headless profiles.
        let dsh_dir = homes.user_profile.join(".dsh");
        let dsh_profiles = dsh_dir.join("profiles");
        for p in ["web", "tui", "headless"] {
            fs::create_dir_all(dsh_profiles.join(p)).unwrap();
        }
        let dsh_web = dsh_profiles.join("web").join("cordis.patch.yml");
        fs::write(&dsh_web, "# header comment\n[]\n").unwrap();
        let dsh_tui = dsh_profiles.join("tui").join("cordis.patch.yml");
        fs::write(
            &dsh_tui,
            "# DSH TUI patches\n- set:\n    timeout: !!js/function '() => 5000'\n",
        )
        .unwrap();
        let dsh_headless = dsh_profiles.join("headless").join("cordis.patch.yml");
        fs::write(&dsh_headless, "[]\n").unwrap();

        let src_exe = std::env::current_exe().unwrap();

        // --no-hooks skips ZCode hook & DSH fastsh-guard.mjs.
        let no_hooks = run_install_with_opts(&homes, &src_exe, false, None, true, true).unwrap();
        assert!(!no_hooks.contains("Enforcement Hooks:"));
        assert!(!dsh_guard_path(&dsh_web).exists());

        // Full --with-rules install.
        let inst = run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        assert!(inst.contains("ZCode"));
        assert!(inst.contains("DSH"));
        assert!(inst.contains("Enforcement Hooks:"));

        // Verify ZCode config, backup, rules, and hook.
        assert!(zcode_cfg.with_file_name("config.json.fastsh.bak").is_file());
        let zc: Value = serde_json::from_str(&fs::read_to_string(&zcode_cfg).unwrap()).unwrap();
        assert_eq!(zc["theme"], "dark");
        assert_eq!(zc["mcp"]["servers"]["other"]["command"], "node");
        assert_eq!(zc["mcp"]["servers"]["fastsh"]["type"], "stdio");
        assert_eq!(zc["mcp"]["servers"]["fastsh"]["enabled"], true);
        assert_eq!(zc["mcp"]["servers"]["fastsh"]["env"]["FOO"], "bar");
        assert_eq!(zc["hooks"]["enabled"], true);
        let zc_pre = zc["hooks"]["events"]["PreToolUse"].as_array().unwrap();
        assert_eq!(zc_pre.len(), 2);
        assert_eq!(zc_pre[1]["hooks"][0]["type"], "process");
        assert_eq!(zc_pre[1]["hooks"][0]["onError"], "allow");

        let zr_text = fs::read_to_string(&zcode_rules).unwrap();
        assert!(zr_text.contains("# User ZCode Rules"));
        assert!(zr_text.contains(RULE_BLOCK_START));

        // Verify ZCode hook evaluation supports snake_case and camelCase payloads.
        let zc_deny = evaluate_pre_tool_use_hook_with_homes(
            HookHost::Zcode,
            r#"{"toolName":"Bash","toolInput":{"command":"dir"}}"#,
            Some(&homes),
        );
        let zc_deny_v: Value = serde_json::from_str(&zc_deny).unwrap();
        assert_eq!(zc_deny_v["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(
            evaluate_pre_tool_use_hook_with_homes(
                HookHost::Zcode,
                r#"{"toolName":"Bash","toolInput":{"command":"npm start","runInBackground":true}}"#,
                Some(&homes),
            ),
            "{}"
        );
        assert_eq!(
            evaluate_pre_tool_use_hook_with_homes(
                HookHost::Zcode,
                r#"{"tool_name":"Bash","tool_input":{"command":"git status # allow-shell"}}"#,
                Some(&homes),
            ),
            "{}"
        );

        // Verify DSH MCP blocks, guards, AGENTS.md, and !!js preservation.
        for p in [&dsh_web, &dsh_tui, &dsh_headless] {
            let txt = fs::read_to_string(p).unwrap();
            assert!(txt.contains(DSH_MCP_START), "{txt}");
            assert!(txt.contains("id: mcp-fastsh"), "{txt}");
            assert!(txt.contains(DSH_HOOK_START), "{txt}");
            assert!(txt.contains("name: './fastsh-guard.mjs'"), "{txt}");
            assert!(dsh_guard_path(p).is_file());
        }
        let tui_txt = fs::read_to_string(&dsh_tui).unwrap();
        assert!(tui_txt.contains("!!js/function '() => 5000'"));
        let web_txt = fs::read_to_string(&dsh_web).unwrap();
        assert!(web_txt.contains("# header comment"));
        assert!(!web_txt.lines().any(|l| l.trim() == "[]"));

        let dsh_rules = dsh_dir.join("AGENTS.md");
        assert!(fs::read_to_string(&dsh_rules).unwrap().contains("mcp__fastsh__run"));

        // Verify uninstall restores clean state.
        let un = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(un.contains("Enforcement Hooks:"));

        // Once uninstalled, ZCode hook must fail open
        assert_eq!(
            evaluate_pre_tool_use_hook_with_homes(
                HookHost::Zcode,
                r#"{"toolName":"Bash","toolInput":{"command":"dir"}}"#,
                Some(&homes),
            ),
            "{}"
        );

        let zc_after: Value = serde_json::from_str(&fs::read_to_string(&zcode_cfg).unwrap()).unwrap();
        assert!(zc_after["mcp"]["servers"].get("fastsh").is_none());
        assert_eq!(zc_after["mcp"]["servers"]["other"]["command"], "node");
        assert_eq!(zc_after["hooks"]["events"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(fs::read_to_string(&zcode_rules).unwrap(), "# User ZCode Rules\nKeep clean.\n");

        // DSH AGENTS.md had no user text -> deleted cleanly.
        assert!(!dsh_rules.exists());
        for p in [&dsh_web, &dsh_tui, &dsh_headless] {
            assert!(!dsh_guard_path(p).exists());
            let after = fs::read_to_string(p).unwrap();
            assert!(!after.contains("mcp-fastsh"), "{after}");
            assert!(!after.contains("fastsh-guard"), "{after}");
        }
        let web_after = fs::read_to_string(&dsh_web).unwrap();
        assert!(web_after.contains("# header comment"));
        assert!(web_after.contains("[]"));
        let tui_after = fs::read_to_string(&dsh_tui).unwrap();
        assert!(tui_after.contains("!!js/function '() => 5000'"));
        assert!(!tui_after.contains("[]"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dsh_guard_js_matches_rust_allow_tokens_and_disable_hook_semantics() {
        for tok in NATIVE_SHELL_ALLOW_TOKENS {
            if *tok == "antigravity_" {
                continue;
            }
            assert!(
                DSH_GUARD_JS.contains(tok),
                "DSH_GUARD_JS missing Rust escape token '{tok}'"
            );
            assert!(
                PI_GUARD_TS.contains(tok),
                "PI_GUARD_TS missing Rust escape token '{tok}'"
            );
        }
        assert!(PI_GUARD_TS.contains("getActiveTools"));
        assert!(PI_GUARD_TS.starts_with(MANAGED_JS_MARKER));
        assert!(DSH_GUARD_JS.contains("'powershell'"));
        assert!(DSH_GUARD_JS.contains("runInBackground"));
        assert!(DSH_GUARD_JS.contains("!== 'false'"));
        assert!(PI_GUARD_TS.contains("!== \"false\""));
        assert!(!is_hook_disabled_str(""));
        assert!(!is_hook_disabled_str("   "));
        assert!(!is_hook_disabled_str("0"));
        assert!(!is_hook_disabled_str(" 0 "));
        assert!(!is_hook_disabled_str("false"));
        assert!(!is_hook_disabled_str("FALSE"));
        assert!(!is_hook_disabled_str("no"));
        assert!(!is_hook_disabled_str("off"));
        assert!(is_hook_disabled_str("1"));
        assert!(is_hook_disabled_str("true"));
    }

    #[test]
    fn grok_and_hermes_install_uninstall_preserves_siblings_and_edge_cases() {
        let (base, homes) = temp_homes("grok_hermes_edge");
        let exe = std::env::current_exe().unwrap();

        // 1. Grok (~/.grok/config.toml + ~/.grok/AGENTS.md)
        let grok_dir = homes.user_profile.join(".grok");
        fs::create_dir_all(&grok_dir).unwrap();
        let grok_cfg = grok_dir.join("config.toml");
        let orig_grok = "# grok user comment\n[mcp_servers.other]\ncommand = \"o.exe\"\n";
        fs::write(&grok_cfg, orig_grok).unwrap();
        let grok_rules = grok_dir.join("AGENTS.md");
        let orig_grok_rules = "# My Grok Global Rules\nKeep concise.\n";
        fs::write(&grok_rules, orig_grok_rules).unwrap();

        // 2. Hermes with siblings before & after `fastsh:`, comment above sibling,
        // nested `env:` + blank line inside `fastsh:`, another `tools:\n  fastsh:` section,
        // and trailing `model:` section below `mcp_servers:`.
        fs::create_dir_all(&homes.hermes_home).unwrap();
        let hermes_cfg = homes.hermes_home.join("config.yaml");
        let initial_hermes = "\
# hermes top comment
mcp_servers: # keep header comment
  github:
    command: npx
  fastsh:
    command: old_fastsh.exe
    args:
      - mcp

    env:
      KEEP_SCOPE_CHECK: '1'
  # local fs server
  filesystem:
    command: npx
    args: ['-y', '@modelcontextprotocol/server-filesystem']

tools:
  fastsh:
    enabled: true

model:
  default: x
";
        fs::write(&hermes_cfg, initial_hermes).unwrap();
        let hermes_soul = homes.hermes_home.join("SOUL.md");
        let orig_soul = "Be direct and technical.\n";
        fs::write(&hermes_soul, orig_soul).unwrap();

        let out1 = run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(out1.contains("Grok") && out1.contains("Hermes"), "out1: {out1}");
        assert!(out1.contains("AGENTS.md") && out1.contains("SOUL.md"), "out1: {out1}");

        let grok_after_install = fs::read_to_string(&grok_cfg).unwrap();
        assert!(grok_after_install.contains("[mcp_servers.fastsh]"));
        assert!(grok_after_install.contains("[mcp_servers.other]"));
        assert!(grok_after_install.contains("# grok user comment"));
        assert!(fs::read_to_string(&grok_rules).unwrap().contains(RULE_BLOCK_START));
        assert!(fs::read_to_string(&hermes_soul).unwrap().contains(RULE_BLOCK_START));

        let hermes_after_install = fs::read_to_string(&hermes_cfg).unwrap();
        assert!(has_yaml_map_entry(&hermes_after_install, "mcp_servers", "fastsh"));
        assert!(hermes_after_install.contains("mcp_servers: # keep header comment"));
        assert!(hermes_after_install.contains("github:\n    command: npx"));
        assert!(hermes_after_install.contains("# local fs server\n  filesystem:"));
        assert!(hermes_after_install.contains("tools:\n  fastsh:\n    enabled: true"));
        assert!(hermes_after_install.contains("model:\n  default: x"));
        assert!(!hermes_after_install.contains("old_fastsh.exe"));
        assert!(!hermes_after_install.contains("KEEP_SCOPE_CHECK"));

        // Reinstall twice is byte-for-byte idempotent on Hermes YAML
        run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert_eq!(fs::read_to_string(&hermes_cfg).unwrap(), hermes_after_install);

        // Uninstall removes ONLY `fastsh` + marked rule blocks; siblings, comments, tools.fastsh, and model survive
        run_uninstall_with_paths(&homes, false).unwrap();
        let grok_after_uninstall = fs::read_to_string(&grok_cfg).unwrap();
        assert!(!grok_after_uninstall.contains("[mcp_servers.fastsh]"));
        assert!(grok_after_uninstall.contains("[mcp_servers.other]"));
        assert_eq!(fs::read_to_string(&grok_rules).unwrap(), orig_grok_rules);
        assert_eq!(fs::read_to_string(&hermes_soul).unwrap(), orig_soul);

        let hermes_after_uninstall = fs::read_to_string(&hermes_cfg).unwrap();
        assert!(!has_yaml_map_entry(&hermes_after_uninstall, "mcp_servers", "fastsh"));
        assert!(hermes_after_uninstall.contains("github:\n    command: npx"));
        assert!(hermes_after_uninstall.contains("# local fs server\n  filesystem:"));
        assert!(hermes_after_uninstall.contains("tools:\n  fastsh:\n    enabled: true"));
        assert!(hermes_after_uninstall.contains("model:\n  default: x"));

        // 3. Empty `mcp_servers: {} # keep` + trailing section -> expand -> remove restores `{}`
        let empty_map_cfg = homes.hermes_home.join("empty_map.yaml");
        let empty_src = "mcp_servers: {} # keep\n\nmodel:\n  default: x\n";
        fs::write(&empty_map_cfg, empty_src).unwrap();
        upsert_yaml_map_entry(&empty_map_cfg, "mcp_servers", "fastsh", &exe, &["mcp".into()]).unwrap();
        let empty_installed = fs::read_to_string(&empty_map_cfg).unwrap();
        assert!(empty_installed.contains("mcp_servers: # keep\n  fastsh:\n"));
        assert!(empty_installed.contains("model:\n  default: x"));
        assert!(remove_yaml_map_entry(&empty_map_cfg, "mcp_servers", "fastsh").unwrap());
        assert_eq!(fs::read_to_string(&empty_map_cfg).unwrap(), empty_src);

        // 4. 4-space child indentation matches existing siblings cleanly
        let four_space_cfg = homes.hermes_home.join("four_space.yaml");
        fs::write(&four_space_cfg, "mcp_servers:\n    github:\n        command: npx\n\nmodel:\n    default: x\n").unwrap();
        upsert_yaml_map_entry(&four_space_cfg, "mcp_servers", "fastsh", &exe, &["mcp".into()]).unwrap();
        let four_txt = fs::read_to_string(&four_space_cfg).unwrap();
        assert!(four_txt.contains("    github:\n        command: npx\n    fastsh:\n      command:"), "four_txt:\n{four_txt}");
        assert!(four_txt.contains("model:\n    default: x"));

        // 5. Non-empty inline flow mapping fails loudly without modifying or backing up file
        let flow_cfg = homes.hermes_home.join("flow.yaml");
        let flow_src = "mcp_servers: { github: { command: npx } }\n";
        fs::write(&flow_cfg, flow_src).unwrap();
        let flow_res = upsert_yaml_map_entry(&flow_cfg, "mcp_servers", "fastsh", &exe, &["mcp".into()]);
        assert!(flow_res.is_err());
        assert_eq!(fs::read_to_string(&flow_cfg).unwrap(), flow_src);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn opencode_and_muse_install_uninstall_handle_jsonc_and_schema() {
        // 1. OpenCode with existing opencode.jsonc (comments + URL string + trailing commas) + AGENTS.md
        let (base, homes) = temp_homes("opencode_muse");
        let exe = std::env::current_exe().unwrap();
        let oc_dir = homes.xdg_config.join("opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        let oc_jsonc = oc_dir.join("opencode.jsonc");
        fs::write(
            &oc_jsonc,
            r#"{
  // Global OpenCode config
  "$schema": "https://opencode.ai/config.json",
  /* existing servers */
  "mcp": {
    "servers": {
      "github": {
        "type": "local",
        "command": ["npx", "-y", "@modelcontextprotocol/server-github"],
      },
    },
  },
}
"#,
        )
        .unwrap();
        let oc_rules = oc_dir.join("AGENTS.md");
        let orig_oc_rules = "# OpenCode rules\nStay concise.\n";
        fs::write(&oc_rules, orig_oc_rules).unwrap();

        // 2. Muse fresh `{}` -> adds schema_version: 1 + TypedStdio fastsh
        let muse_dir = homes.xdg_config.join("muse");
        fs::create_dir_all(&muse_dir).unwrap();
        let muse_cfg = muse_dir.join("settings.json");
        fs::write(&muse_cfg, "{}").unwrap();

        let out = run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(out.contains("OpenCode") && out.contains("Muse"), "out: {out}");
        assert!(out.contains("AGENTS.md"), "out: {out}");
        assert!(!oc_dir.join("opencode.json").exists(), "should update existing opencode.jsonc");
        assert!(oc_dir.join("opencode.jsonc.fastsh.bak").is_file());

        let oc_val: Value = serde_json::from_str(&fs::read_to_string(&oc_jsonc).unwrap()).unwrap();
        assert_eq!(oc_val["$schema"], "https://opencode.ai/config.json");
        assert_eq!(oc_val["mcp"]["servers"]["github"]["type"], "local");
        let oc_fastsh = oc_val["mcp"]["servers"]["fastsh"].as_object().unwrap();
        assert_eq!(oc_fastsh["type"], "local");
        let cmd_arr = oc_fastsh["command"].as_array().unwrap();
        assert_eq!(cmd_arr.last().unwrap(), "mcp");
        assert!(!oc_fastsh.contains_key("args"));
        assert!(!oc_fastsh.contains_key("enabled"));
        assert!(fs::read_to_string(&oc_rules).unwrap().contains(RULE_BLOCK_START));

        // OpenCode `disabled: true` is treated as unconfigured, and reinstall clears it
        let mut disabled_oc = oc_val.clone();
        disabled_oc["mcp"]["servers"]["fastsh"]["disabled"] = json!(true);
        fs::write(&oc_jsonc, serde_json::to_string_pretty(&disabled_oc).unwrap()).unwrap();
        assert!(!json_servers_has_fastsh(
            &fs::read_to_string(&oc_jsonc).unwrap(),
            &["mcp", "servers"],
            JsonServerShape::LocalArgv
        ));
        run_install_with_opts(&homes, &exe, false, None, false, false).unwrap();
        let re_enabled_oc: Value = serde_json::from_str(&fs::read_to_string(&oc_jsonc).unwrap()).unwrap();
        assert!(re_enabled_oc["mcp"]["servers"]["fastsh"].get("disabled").is_none());

        let muse_val: Value = serde_json::from_str(&fs::read_to_string(&muse_cfg).unwrap()).unwrap();
        assert_eq!(muse_val["schema_version"], 1);
        assert_eq!(muse_val["mcpServers"]["fastsh"]["type"], "stdio");
        assert_eq!(muse_val["mcpServers"]["fastsh"]["enabled"], true);

        // Existing Muse schema_version: 2 + sibling server survive install/uninstall
        run_uninstall_with_paths(&homes, false).unwrap();
        let oc_after: Value = serde_json::from_str(&fs::read_to_string(&oc_jsonc).unwrap()).unwrap();
        assert!(oc_after["mcp"]["servers"].get("fastsh").is_none());
        assert_eq!(oc_after["mcp"]["servers"]["github"]["type"], "local");
        assert_eq!(fs::read_to_string(&oc_rules).unwrap(), orig_oc_rules);

        let muse_v2 = r#"{"schema_version":2,"mcpServers":{"other":{"type":"stdio","command":"o.exe","args":[]}}}"#;
        fs::write(&muse_cfg, muse_v2).unwrap();
        run_install_with_opts(&homes, &exe, false, None, false, false).unwrap();
        let muse_v2_installed: Value = serde_json::from_str(&fs::read_to_string(&muse_cfg).unwrap()).unwrap();
        assert_eq!(muse_v2_installed["schema_version"], 2);
        assert!(muse_v2_installed["mcpServers"]["fastsh"].is_object());
        run_uninstall_with_paths(&homes, false).unwrap();
        let muse_v2_after: Value = serde_json::from_str(&fs::read_to_string(&muse_cfg).unwrap()).unwrap();
        assert_eq!(muse_v2_after["schema_version"], 2);
        assert!(muse_v2_after["mcpServers"].get("fastsh").is_none());
        assert!(muse_v2_after["mcpServers"].get("other").is_some());

        // 3. OpenCode with existing `opencode.json` updates in place without creating `.jsonc`
        let (base2, homes2) = temp_homes("opencode_json_only");
        let oc_dir2 = homes2.xdg_config.join("opencode");
        fs::create_dir_all(&oc_dir2).unwrap();
        let oc_json2 = oc_dir2.join("opencode.json");
        fs::write(&oc_json2, "{}").unwrap();
        run_install_with_opts(&homes2, &exe, false, None, false, false).unwrap();
        assert!(!oc_dir2.join("opencode.jsonc").exists());
        let oc2_val: Value = serde_json::from_str(&fs::read_to_string(&oc_json2).unwrap()).unwrap();
        assert_eq!(oc2_val["mcp"]["servers"]["fastsh"]["type"], "local");

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&base2);
    }

    #[test]
    fn pi_install_uninstall_tilde_and_user_owned_guard_safety() {
        let up = Path::new("C:\\Users\\demo");
        assert_eq!(expand_tilde_env("~", up), Some(up.to_path_buf()));
        assert_eq!(
            expand_tilde_env("~/.pi/agent", up),
            Some(up.join(".pi/agent"))
        );
        assert_eq!(
            expand_tilde_env("~\\.pi\\agent", up),
            Some(up.join(".pi\\agent"))
        );
        assert_eq!(expand_tilde_env("   ", up), None);
        assert_eq!(
            expand_tilde_env("D:\\custom\\pi", up),
            Some(PathBuf::from("D:\\custom\\pi"))
        );

        // 1. Dry-run makes zero modifications
        let (dry_base, dry_homes) = temp_homes("pi_dry");
        let dry_pi = dry_homes.pi_agent_home.clone();
        fs::create_dir_all(&dry_pi).unwrap();
        let dry_cfg = dry_pi.join("mcp.json");
        let orig_dry = r#"{"mcpServers":{"other":{"command":"o.exe"}}}"#;
        fs::write(&dry_cfg, orig_dry).unwrap();
        let exe = std::env::current_exe().unwrap();
        let dry_out = run_install_with_opts(&dry_homes, &exe, true, None, true, false).unwrap();
        assert!(dry_out.contains("dry-run") && dry_out.contains("Pi "), "{dry_out}");
        assert!(dry_out.contains("fastsh-guard.ts"), "{dry_out}");
        assert_eq!(fs::read_to_string(&dry_cfg).unwrap(), orig_dry);
        assert!(!dry_pi.join("AGENTS.md").exists());
        assert!(!dry_pi.join("extensions").join("fastsh-guard.ts").exists());

        // 2. Live install preserves sibling + writes rules & managed guard; uninstall removes only fastsh artifacts
        let (base, homes) = temp_homes("pi_roundtrip");
        let pi_dir = homes.pi_agent_home.clone();
        fs::create_dir_all(&pi_dir).unwrap();
        let pi_cfg = pi_dir.join("mcp.json");
        fs::write(
            &pi_cfg,
            r#"{"mcpServers":{"magpie-artifacts":{"command":"magpie.exe","args":["mcp","artifacts"]}}}"#,
        )
        .unwrap();

        let out = run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(out.contains("Pi "), "out: {out}");
        let val: Value = serde_json::from_str(&fs::read_to_string(&pi_cfg).unwrap()).unwrap();
        assert!(val["mcpServers"]["magpie-artifacts"].is_object());
        assert_eq!(val["mcpServers"]["fastsh"]["args"][0], "mcp");
        assert!(pi_dir.join("mcp.json.fastsh.bak").is_file());
        let rules_body = fs::read_to_string(pi_dir.join("AGENTS.md")).unwrap();
        assert!(rules_body.contains(RULE_BLOCK_START) && rules_body.contains("mcp__fastsh__run"));
        let guard = pi_dir.join("extensions").join("fastsh-guard.ts");
        assert!(is_managed_file(&guard, MANAGED_JS_MARKER));

        // Idempotent reinstall
        run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        let again: Value = serde_json::from_str(&fs::read_to_string(&pi_cfg).unwrap()).unwrap();
        assert_eq!(again["mcpServers"]["fastsh"], val["mcpServers"]["fastsh"]);

        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("Pi "), "uout: {uout}");
        let after: Value = serde_json::from_str(&fs::read_to_string(&pi_cfg).unwrap()).unwrap();
        assert!(after["mcpServers"].get("fastsh").is_none());
        assert!(after["mcpServers"]["magpie-artifacts"].is_object());
        assert!(!guard.exists());
        assert!(!has_marked_block(&pi_dir.join("AGENTS.md"), RULE_BLOCK_START));

        // 3. Existing user-owned extension is never overwritten on install and never deleted on uninstall
        let (user_base, user_homes) = temp_homes("pi_user_ext");
        let user_guard = user_homes.pi_agent_home.join("extensions").join("fastsh-guard.ts");
        fs::create_dir_all(user_guard.parent().unwrap()).unwrap();
        let custom_src = "export default function mine() { return 'keep'; }\n";
        fs::write(&user_guard, custom_src).unwrap();

        let udry = run_install_with_opts(&user_homes, &exe, true, None, true, false).unwrap();
        assert!(udry.contains("would skip") && udry.contains("user-owned file"), "{udry}");
        let ulive = run_install_with_opts(&user_homes, &exe, false, None, true, false).unwrap();
        assert!(ulive.contains("skipped") && ulive.contains("user-owned file"), "{ulive}");
        assert_eq!(fs::read_to_string(&user_guard).unwrap(), custom_src);
        assert!(!user_guard.with_extension("ts.fastsh.bak").exists());

        run_uninstall_with_paths(&user_homes, false).unwrap();
        assert_eq!(fs::read_to_string(&user_guard).unwrap(), custom_src);

        let _ = fs::remove_dir_all(&dry_base);
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&user_base);
    }

    #[test]
    fn gates_rules_and_hooks_on_mcp_configured_preventing_claude_deadlock_and_gemini_bootstrap() {
        let (base, homes) = temp_homes("mcp_gating");
        let exe = std::env::current_exe().unwrap();

        // 1. Machine has `~/.claude/` dir (no `~/.claude.json`) + `~/.gemini/` dir (Gemini CLI only, no Antigravity MCP config)
        let claude_dir = homes.user_profile.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        let gemini_dir = homes.user_profile.join(".gemini");
        fs::create_dir_all(&gemini_dir).unwrap();
        fs::write(gemini_dir.join("settings.json"), r#"{"theme":"Default"}"#).unwrap();

        let out = run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(!out.contains("Enforcement Hooks:"), "should not emit hooks without MCP: {out}");
        assert!(
            !claude_dir.join("settings.json").exists(),
            "must not write Claude Code Bash hook when .claude.json is absent"
        );
        assert!(
            !claude_dir.join("rules").join("fastsh.md").exists(),
            "must not write Claude Code rules when .claude.json is absent"
        );
        assert!(
            !gemini_dir.join("config").exists(),
            "must not bootstrap phantom ~/.gemini/config/ from Gemini CLI ~/.gemini/"
        );

        // Repeat install still must not create phantom ~/.gemini/config/
        run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(!gemini_dir.join("config").exists());

        // 2. Corrupt `.claude.json` as the sole detected target -> install returns Err and does NOT write Bash hook
        let claude_json = homes.user_profile.join(".claude.json");
        fs::write(&claude_json, "{corrupt json").unwrap();
        let err = run_install_with_opts(&homes, &exe, false, None, true, false)
            .expect_err("all detected targets failing must return Err");
        assert!(err.contains("all 1 detected target(s) failed"), "{err}");
        assert!(
            !claude_dir.join("settings.json").exists(),
            "must not write Bash hook when Claude Code MCP config failed"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unclosed_marked_block_refuses_to_wipe_to_eof() {
        let (base, homes) = temp_homes("unclosed_block");
        let path = homes.user_profile.join("AGENTS.md");
        let orig = format!(
            "# Header\n{RULE_BLOCK_START}\n# old\nImportant user rules below unclosed marker!\n"
        );
        fs::write(&path, &orig).unwrap();

        let err_up = upsert_marked_block(
            &path,
            RULE_BLOCK_START,
            RULE_BLOCK_END,
            "# new",
            EmptyFilePolicy::DeleteFile,
        )
        .expect_err("unclosed start marker must error on upsert");
        assert!(err_up.contains("unclosed marker block"), "{err_up}");
        assert_eq!(fs::read_to_string(&path).unwrap(), orig);

        let err_rm = remove_marked_block(
            &path,
            RULE_BLOCK_START,
            RULE_BLOCK_END,
            EmptyFilePolicy::DeleteFile,
        )
        .expect_err("unclosed start marker must error on remove");
        assert!(err_rm.contains("unclosed marker block"), "{err_rm}");
        assert_eq!(fs::read_to_string(&path).unwrap(), orig);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn toml_inline_mcp_servers_table_handled_and_non_empty_rejected_cleanly() {
        let (base, homes) = temp_homes("toml_inline");
        let exe = std::env::current_exe().unwrap();

        // 1. Empty `mcp_servers = {} # keep` -> expands cleanly without duplicate key
        let empty_toml = homes.user_profile.join("empty.toml");
        fs::write(&empty_toml, "model = 'gpt-5'\nmcp_servers = {} # keep note\n").unwrap();
        upsert_codex_toml_config(&empty_toml, &exe, &["mcp".into()]).unwrap();
        let after = fs::read_to_string(&empty_toml).unwrap();
        assert!(!after.contains("mcp_servers = {}"), "{after}");
        assert!(after.contains("# keep note"), "{after}");
        assert!(after.contains("[mcp_servers.fastsh]"), "{after}");

        // 2. Non-empty inline `mcp_servers = { ... }` -> rejected cleanly without backup or edit
        let non_empty = homes.user_profile.join("non_empty.toml");
        let orig = "mcp_servers = { other = { command = 'o.exe' } }\n";
        fs::write(&non_empty, orig).unwrap();
        let err = upsert_codex_toml_config(&non_empty, &exe, &["mcp".into()])
            .expect_err("non-empty inline TOML table must be rejected");
        assert!(err.contains("non-empty inline TOML table"), "{err}");
        assert_eq!(fs::read_to_string(&non_empty).unwrap(), orig);
        assert!(!non_empty.with_extension("toml.fastsh.bak").exists());

        // 3. Non-empty inline `mcp_servers = { fastsh = { command = 'o.exe' } }` -> detected & rejected on remove
        let has_f = homes.user_profile.join("inline_fastsh.toml");
        let orig_f = "mcp_servers = { fastsh = { command = 'o.exe' } }\n";
        fs::write(&has_f, orig_f).unwrap();
        assert!(has_codex_fastsh_section(orig_f));
        assert!(remove_codex_toml_config(&has_f).is_err());
        assert_eq!(fs::read_to_string(&has_f).unwrap(), orig_f);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dsh_user_owned_guard_is_preserved_and_atomic_write_rejects_dir() {
        let (base, homes) = temp_homes("dsh_user_guard");
        let exe = std::env::current_exe().unwrap();

        let dsh_web_dir = homes.user_profile.join(".dsh").join("profiles").join("web");
        fs::create_dir_all(&dsh_web_dir).unwrap();
        let cordis = dsh_web_dir.join("cordis.patch.yml");
        fs::write(&cordis, "[]\n").unwrap();
        let user_guard = dsh_web_dir.join("fastsh-guard.mjs");
        let custom_js = "export const name = 'my-custom-guard';\n";
        fs::write(&user_guard, custom_js).unwrap();

        let out = run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(out.contains("skipped") && out.contains("user-owned file"), "{out}");
        assert_eq!(fs::read_to_string(&user_guard).unwrap(), custom_js);
        assert!(!fs::read_to_string(&cordis).unwrap().contains("fastsh-guard"));

        run_uninstall_with_paths(&homes, false).unwrap();
        assert_eq!(fs::read_to_string(&user_guard).unwrap(), custom_js);

        // P0-8: atomic_write_text delegates to atomic_fs and rejects directory without temp files
        let err = atomic_write_text(&dsh_web_dir, "bad").expect_err("directory must fail");
        assert!(err.contains("write error"), "{err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn docs_cover_every_agent_display_name() {
        let readme = include_str!("../README.md");
        let setup = include_str!("../docs/AGENT_SETUP.md");
        for agent in AGENTS {
            assert!(
                readme.contains(agent.display_name),
                "README.md missing agent display_name `{}` (id: `{}`)",
                agent.display_name,
                agent.id
            );
            assert!(
                setup.contains(agent.display_name),
                "docs/AGENT_SETUP.md missing agent display_name `{}` (id: `{}`)",
                agent.display_name,
                agent.id
            );
        }
    }

    #[test]
    fn registry_driven_detect_targets_and_presets_match_13_agents() {
        let (base, homes) = temp_homes("registry_detect");
        // Verify ZCode detect_rel_dir (.zcode dir detects even before .zcode/cli exists)
        fs::create_dir_all(homes.user_profile.join(".zcode")).unwrap();
        // Verify OpenCode preferred_alt_file_name precedence when both opencode.json and opencode.jsonc exist
        let oc_dir = homes.xdg_config.join("opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        fs::write(oc_dir.join("opencode.json"), "{}").unwrap();
        fs::write(oc_dir.join("opencode.jsonc"), "{}").unwrap();

        let targets = detect_targets(&homes);
        for spec in AGENTS {
            assert!(
                targets.iter().any(|t| t.id == spec.id),
                "detect_targets missing AgentSpec `{}`",
                spec.id
            );
        }
        let zcode = targets.iter().find(|t| t.id == "zcode").unwrap();
        assert!(zcode.detected, "zcode must detect from .zcode dir via detect_rel_dir");
        assert!(zcode.config_path.ends_with("config.json"));
        let oc = targets.iter().find(|t| t.id == "opencode").unwrap();
        assert!(
            oc.config_path.ends_with("opencode.jsonc"),
            "opencode.jsonc must take precedence over opencode.json, got {}",
            oc.config_path.display()
        );
        assert_eq!(
            targets.iter().find(|t| t.id == "antigravity").unwrap().default_preset,
            Some("gemini")
        );
        assert_eq!(
            targets.iter().find(|t| t.id == "claude-code").unwrap().default_preset,
            Some("claude")
        );
        assert_eq!(
            targets.iter().find(|t| t.id == "codex").unwrap().default_preset,
            Some("chatgpt")
        );
        assert!(DSH_GUARD_JS.contains("function envFlagEnabled("));
        assert!(PI_GUARD_TS.contains("function envFlagEnabled("));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn task_based_rules_omit_aggressive_always_route_and_gate_allow_shell_on_hooks() {
        let (base, homes) = temp_homes("rules_hook_gating");
        let exe = std::env::current_exe().unwrap();

        // Setup Antigravity (hooked), Claude Code (hooked), Grok (no hook), Hermes (no hook)
        let agy_cfg_dir = homes.user_profile.join(".gemini").join("config");
        fs::create_dir_all(&agy_cfg_dir).unwrap();
        fs::write(agy_cfg_dir.join("mcp_config.json"), "{}").unwrap();
        fs::write(homes.user_profile.join(".claude.json"), "{}").unwrap();
        let grok_dir = homes.user_profile.join(".grok");
        fs::create_dir_all(&grok_dir).unwrap();
        fs::write(grok_dir.join("config.toml"), "").unwrap();
        fs::create_dir_all(&homes.hermes_home).unwrap();
        fs::write(homes.hermes_home.join("config.yaml"), "mcp_servers: {}\n").unwrap();

        // 1. With --no-hooks: rules must NOT mention `# allow-shell`
        run_install_with_opts(&homes, &exe, false, None, true, true).unwrap();
        let agy_no_hooks = fs::read_to_string(agy_cfg_dir.join("rules").join("fastsh.md")).unwrap();
        let cc_no_hooks =
            fs::read_to_string(homes.user_profile.join(".claude").join("rules").join("fastsh.md"))
                .unwrap();
        let grok_no_hooks = fs::read_to_string(grok_dir.join("AGENTS.md")).unwrap();
        let hermes_no_hooks = fs::read_to_string(homes.hermes_home.join("SOUL.md")).unwrap();
        for rule in [&agy_no_hooks, &cc_no_hooks, &grok_no_hooks, &hermes_no_hooks] {
            assert!(!rule.to_ascii_lowercase().contains("always route"), "{rule}");
            assert!(!rule.contains("# allow-shell"), "{rule}");
            assert!(rule.contains("shell parse error"), "{rule}");
            assert!(rule.contains("unsupported flag"), "{rule}");
            assert!(!rule.contains("$(("), "{rule}");
            assert!(rule.contains("FASTSH_NO_BUILTIN"), "{rule}");
            assert!(rule.contains("compact: true"), "{rule}");
            assert!(rule.contains("max_output_bytes"), "{rule}");
        }
        assert!(agy_no_hooks.contains("trigger: always_on"));

        // 2. With hooks enabled (no_hooks = false): hooked hosts get `# allow-shell`, hookless hosts do NOT
        run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        let agy_with_hooks = fs::read_to_string(agy_cfg_dir.join("rules").join("fastsh.md")).unwrap();
        let cc_with_hooks =
            fs::read_to_string(homes.user_profile.join(".claude").join("rules").join("fastsh.md"))
                .unwrap();
        let grok_with_hooks = fs::read_to_string(grok_dir.join("AGENTS.md")).unwrap();
        let hermes_with_hooks = fs::read_to_string(homes.hermes_home.join("SOUL.md")).unwrap();

        assert!(agy_with_hooks.contains("# allow-shell"));
        assert!(cc_with_hooks.contains("# allow-shell"));
        assert!(!grok_with_hooks.contains("# allow-shell"));
        assert!(!hermes_with_hooks.contains("# allow-shell"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_omp_agent_home_handles_profiles_and_rejects_traversal() {
        let up = Path::new(r"C:\Users\alice");
        assert_eq!(
            resolve_omp_agent_home(up, None, None),
            up.join(".omp").join("agent")
        );
        assert_eq!(
            resolve_omp_agent_home(up, None, Some("work")),
            up.join(".omp").join("profiles").join("work").join("agent")
        );
        assert_eq!(
            resolve_omp_agent_home(up, None, Some("default")),
            up.join(".omp").join("agent")
        );
        assert_eq!(
            resolve_omp_agent_home(up, Some(".custom-omp"), Some("team_1.dev")),
            up.join(".custom-omp").join("profiles").join("team_1.dev").join("agent")
        );
        // Rejects path traversal / invalid profile syntax cleanly
        assert_eq!(
            resolve_omp_agent_home(up, Some("../evil"), Some("../evil")),
            up.join(".omp").join("agent")
        );
        assert_eq!(
            resolve_omp_agent_home(up, Some(r"a\b"), Some("bad.")),
            up.join(".omp").join("agent")
        );
    }

    #[test]
    fn install_supports_oh_my_pi_alongside_pi_cleanly() {
        let (base, homes) = temp_homes("omp_pi_coexist");
        fs::create_dir_all(&homes.pi_agent_home).unwrap();
        fs::create_dir_all(&homes.omp_agent_home).unwrap();

        let pi_cfg = homes.pi_agent_home.join("mcp.json");
        let omp_cfg = homes.omp_agent_home.join("mcp.json");
        fs::write(&pi_cfg, r#"{"mcpServers":{"pi-tool":{"command":"pi-tool.exe"}}}"#).unwrap();
        fs::write(&omp_cfg, r#"{"mcpServers":{"omp-tool":{"command":"omp-tool.exe"}}}"#).unwrap();

        let exe = std::env::current_exe().unwrap();

        // Dry-run makes zero changes
        let dry_out = run_install_with_opts(&homes, &exe, true, None, true, false).unwrap();
        assert!(dry_out.contains("Oh-My-Pi"), "{dry_out}");
        assert!(dry_out.contains("Pi"), "{dry_out}");
        assert!(!homes.omp_agent_home.join("AGENTS.md").exists());
        assert!(!homes.omp_agent_home.join("extensions").join("fastsh-guard.ts").exists());

        // Live install wires both Pi and Oh-My-Pi independently
        run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();

        for (dir, sibling_key) in [
            (&homes.pi_agent_home, "pi-tool"),
            (&homes.omp_agent_home, "omp-tool"),
        ] {
            let cfg_txt = fs::read_to_string(dir.join("mcp.json")).unwrap();
            let v: serde_json::Value = serde_json::from_str(&cfg_txt).unwrap();
            assert!(v["mcpServers"][sibling_key].is_object());
            assert!(v["mcpServers"]["fastsh"].is_object());
            assert!(has_marked_block(&dir.join("AGENTS.md"), RULE_BLOCK_START));
            let guard_txt = fs::read_to_string(dir.join("extensions").join("fastsh-guard.ts")).unwrap();
            assert!(guard_txt.contains(MANAGED_JS_MARKER));
        }

        // Uninstall removes fastsh entries and guards while preserving sibling configs
        run_uninstall_with_paths(&homes, false).unwrap();
        for (dir, sibling_key) in [
            (&homes.pi_agent_home, "pi-tool"),
            (&homes.omp_agent_home, "omp-tool"),
        ] {
            let cfg_txt = fs::read_to_string(dir.join("mcp.json")).unwrap();
            let v: serde_json::Value = serde_json::from_str(&cfg_txt).unwrap();
            assert!(v["mcpServers"][sibling_key].is_object());
            assert!(v["mcpServers"].get("fastsh").is_none());
            assert!(!has_marked_block(&dir.join("AGENTS.md"), RULE_BLOCK_START));
            assert!(!dir.join("extensions").join("fastsh-guard.ts").exists());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn run_hook_infallible_emits_single_line_json_and_antigravity_cmd_has_no_if_exist_hazard() {
        for (host, expected) in [
            ("antigravity", r#"{"decision":"ask"}"#),
            ("agy", r#"{"decision":"ask"}"#),
            ("claude-code", "{}"),
            ("zcode", "{}"),
        ] {
            let out = run_hook_infallible_with(host, || {
                run_hook_from_reader(host, &mut std::io::empty())
            });
            assert_eq!(out, expected, "host={host}");
            assert!(!out.contains('\n') && !out.contains('\r'), "host={host}: {out}");
            assert!(serde_json::from_str::<Value>(&out).is_ok(), "host={host}: {out}");
        }

        // Unknown/empty host fails HookHost::parse before reading stdin -> safe to call directly.
        for bad_host in ["unknown-host", ""] {
            let out = run_hook_infallible(bad_host);
            assert_eq!(out, "{}", "bad_host={bad_host}");
            assert!(!out.contains('\n') && !out.contains('\r'));
            assert!(serde_json::from_str::<Value>(&out).is_ok());
        }

        // Fallback helper + Err/panic recovery
        assert_eq!(hook_fallback_json("antigravity"), r#"{"decision":"ask"}"#);
        assert_eq!(hook_fallback_json("claude-code"), "{}");
        assert_eq!(hook_fallback_json("unknown-host"), "{}");

        assert_eq!(
            run_hook_infallible_with("antigravity", || Err("simulated hook error".into())),
            r#"{"decision":"ask"}"#
        );
        assert_eq!(
            run_hook_infallible_with("claude-code", || Err("simulated hook error".into())),
            "{}"
        );
        assert_eq!(
            run_hook_infallible_with("antigravity", || -> Result<String, String> {
                panic!("simulated hook panic")
            }),
            r#"{"decision":"ask"}"#
        );
        assert_eq!(
            run_hook_infallible_with("zcode", || -> Result<String, String> {
                panic!("simulated hook panic")
            }),
            "{}"
        );

        // Simplified Antigravity hook command avoids cmd.exe `if exist (...)` parenthesis hazard.
        let paren_exe = Path::new(r"C:\Users\Alice (Work)\AppData\Local\fastsh\fastsh.exe");
        let cmd = antigravity_hook_command(paren_exe);
        assert_eq!(
            cmd,
            r#""C:\Users\Alice (Work)\AppData\Local\fastsh\fastsh.exe" hook antigravity"#
        );
        assert!(!cmd.to_ascii_lowercase().contains("if exist"), "{cmd}");
        assert!(!cmd.contains("else ("), "{cmd}");
    }

    #[test]
    fn uninstall_warns_with_line_range_on_unclosed_markers_and_cleans_other_targets() {
        let (base, homes) = temp_homes("uninstall_unclosed_resilient");

        // 1. Valid Claude Code MCP target (must be cleaned cleanly despite warnings elsewhere)
        let claude_cfg = homes.user_profile.join(".claude.json");
        fs::write(
            &claude_cfg,
            r#"{"mcpServers":{"fastsh":{"command":"fastsh.exe","args":["mcp"]},"other":{"command":"other.exe"}}}"#,
        )
        .unwrap();

        // 2. Valid Antigravity MCP + legacy `if exist` hook (must still be cleanly removed!)
        let agy_dir = homes.user_profile.join(".gemini").join("config");
        fs::create_dir_all(&agy_dir).unwrap();
        let agy_mcp = agy_dir.join("mcp_config.json");
        fs::write(
            &agy_mcp,
            r#"{"mcpServers":{"fastsh":{"command":"fastsh.exe","args":["mcp"]}}}"#,
        )
        .unwrap();
        let agy_hooks = agy_dir.join("hooks.json");
        let legacy_agy_hooks = serde_json::to_string_pretty(&json!({
            "user-lint": { "PreToolUse": [] },
            "fastsh-enforce": {
                "PreToolUse": [{
                    "matcher": "run_command",
                    "hooks": [{
                        "type": "command",
                        "command": "if exist \"C:\\Users\\Alice (Work)\\fastsh.exe\" (\"C:\\Users\\Alice (Work)\\fastsh.exe\" hook antigravity) else (echo {\"decision\":\"ask\"})",
                        "timeout": 5
                    }]
                }]
            }
        }))
        .unwrap();
        fs::write(&agy_hooks, &legacy_agy_hooks).unwrap();

        // 3. Unclosed marked-block rule in Grok AGENTS.md (lines 2..=4)
        let grok_dir = homes.user_profile.join(".grok");
        fs::create_dir_all(&grok_dir).unwrap();
        let agents_md = grok_dir.join("AGENTS.md");
        let agents_orig = format!(
            "# Header\n{RULE_BLOCK_START}\n# fastsh rule\nImportant user notes below\n"
        );
        fs::write(&agents_md, &agents_orig).unwrap();

        // 4. Unclosed DSH MCP marker in web/cordis.patch.yml (lines 2..=4)
        let dsh_web = homes.user_profile.join(".dsh").join("profiles").join("web");
        fs::create_dir_all(&dsh_web).unwrap();
        let web_cordis = dsh_web.join("cordis.patch.yml");
        let web_cordis_orig = format!(
            "# User DSH web config\n{DSH_MCP_START}\n- insert:\n    - id: mcp-fastsh\n"
        );
        fs::write(&web_cordis, &web_cordis_orig).unwrap();

        // 5. Unclosed DSH guard hook marker in tui/cordis.patch.yml (lines 3..=6) + managed guard file
        let dsh_tui = homes.user_profile.join(".dsh").join("profiles").join("tui");
        fs::create_dir_all(&dsh_tui).unwrap();
        let tui_cordis = dsh_tui.join("cordis.patch.yml");
        let tui_cordis_orig = format!(
            "# User DSH tui config\n- id: user-plugin\n{DSH_HOOK_START}\n- insert:\n    - id: fastsh-guard\n      name: './fastsh-guard.mjs'\n"
        );
        fs::write(&tui_cordis, &tui_cordis_orig).unwrap();
        let tui_guard = dsh_tui.join("fastsh-guard.mjs");
        fs::write(&tui_guard, DSH_GUARD_JS).unwrap();

        // Dry-run must surface identical warnings with 1-based line ranges instead of `✔ would remove`
        let dry_out = run_uninstall_with_paths(&homes, true).unwrap();
        assert!(dry_out.contains("Warnings:"), "{dry_out}");
        assert!(dry_out.contains("⚠"), "{dry_out}");
        assert!(dry_out.contains("at line 2"), "{dry_out}");
        assert!(dry_out.contains("lines 2..=4"), "{dry_out}");
        assert!(dry_out.contains("at line 3"), "{dry_out}");
        assert!(dry_out.contains("lines 3..=6"), "{dry_out}");
        assert!(dry_out.contains("cordis.patch.yml"), "{dry_out}");
        assert!(
            dry_out.contains("fastsh-guard.mjs was preserved to avoid breaking DSH's YAML import"),
            "{dry_out}"
        );
        assert!(
            !dry_out.contains(&format!(
                "would remove fastsh rules from {}",
                agents_md.display()
            )),
            "dry-run must not falsely claim it would remove unclosed rule block:\n{dry_out}"
        );
        assert!(
            !dry_out.contains(&format!(
                "would remove fastsh from {}",
                web_cordis.display()
            )),
            "dry-run must not falsely claim it would remove unclosed DSH MCP block:\n{dry_out}"
        );
        assert!(
            !dry_out.contains(&format!(
                "would remove fastsh guard from {}",
                tui_cordis.display()
            )),
            "dry-run must not falsely claim it would remove unclosed DSH hook block:\n{dry_out}"
        );
        // Dry-run modifies zero files
        assert_eq!(fs::read_to_string(&agents_md).unwrap(), agents_orig);
        assert_eq!(fs::read_to_string(&web_cordis).unwrap(), web_cordis_orig);
        assert_eq!(fs::read_to_string(&tui_cordis).unwrap(), tui_cordis_orig);
        assert!(tui_guard.is_file());

        // Live uninstall warns on all 3 unclosed files, preserves them + fastsh-guard.mjs,
        // and still cleans Claude Code MCP, Antigravity MCP, and legacy `if exist` Antigravity hook!
        let live_out = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(live_out.contains("Warnings:"), "{live_out}");
        assert!(live_out.contains("⚠"), "{live_out}");
        assert!(live_out.contains("lines 2..=4"), "{live_out}");
        assert!(live_out.contains("lines 3..=6"), "{live_out}");
        assert!(
            live_out.contains("fastsh-guard.mjs was preserved to avoid breaking DSH's YAML import"),
            "{live_out}"
        );

        // Unclosed files + DSH guard file remain untouched
        assert_eq!(fs::read_to_string(&agents_md).unwrap(), agents_orig);
        assert_eq!(fs::read_to_string(&web_cordis).unwrap(), web_cordis_orig);
        assert_eq!(fs::read_to_string(&tui_cordis).unwrap(), tui_cordis_orig);
        assert_eq!(fs::read_to_string(&tui_guard).unwrap(), DSH_GUARD_JS);

        // Valid sibling targets & legacy Antigravity `if exist` hook were cleanly removed
        let claude_after: Value =
            serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert!(claude_after["mcpServers"].get("fastsh").is_none());
        assert!(claude_after["mcpServers"].get("other").is_some());

        let agy_mcp_after: Value =
            serde_json::from_str(&fs::read_to_string(&agy_mcp).unwrap()).unwrap();
        assert!(agy_mcp_after["mcpServers"].get("fastsh").is_none());

        let agy_hooks_after: Value =
            serde_json::from_str(&fs::read_to_string(&agy_hooks).unwrap()).unwrap();
        assert!(agy_hooks_after.get("user-lint").is_some());
        assert!(agy_hooks_after.get("fastsh-enforce").is_none());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_codex_home_expands_tilde_and_falls_back_to_dot_codex() {
        let up = Path::new(r"C:\Users\tester");
        assert_eq!(resolve_codex_home(up, None), up.join(".codex"));
        assert_eq!(resolve_codex_home(up, Some("")), up.join(".codex"));
        assert_eq!(resolve_codex_home(up, Some("   ")), up.join(".codex"));
        assert_eq!(resolve_codex_home(up, Some("~")), up);
        assert_eq!(
            resolve_codex_home(up, Some("~/custom-codex")),
            up.join("custom-codex")
        );
        assert_eq!(
            resolve_codex_home(up, Some(r"~\custom-codex")),
            up.join("custom-codex")
        );
        assert_eq!(
            resolve_codex_home(up, Some(r"D:\codex-home")),
            PathBuf::from(r"D:\codex-home")
        );
    }

    #[test]
    fn resolve_claude_dirs_uses_claude_config_dir_or_defaults() {
        let up = Path::new(r"C:\Users\tester");
        let default = (up.to_path_buf(), up.join(".claude"));
        assert_eq!(resolve_claude_dirs(up, None), default);
        assert_eq!(resolve_claude_dirs(up, Some("")), default);
        assert_eq!(resolve_claude_dirs(up, Some("   ")), default);
        assert_eq!(resolve_claude_dirs(up, Some("~")), (up.to_path_buf(), up.to_path_buf()));
        assert_eq!(
            resolve_claude_dirs(up, Some("~/claude-alt")),
            (up.join("claude-alt"), up.join("claude-alt"))
        );
        assert_eq!(
            resolve_claude_dirs(up, Some(r"~\claude-alt")),
            (up.join("claude-alt"), up.join("claude-alt"))
        );
        assert_eq!(
            resolve_claude_dirs(up, Some(r"E:\claude-cfg")),
            (PathBuf::from(r"E:\claude-cfg"), PathBuf::from(r"E:\claude-cfg"))
        );
    }

    #[test]
    fn claude_config_dir_install_hook_and_uninstall_stay_isolated_from_default_dir() {
        let (base, mut homes) = temp_homes("claude_config_dir");
        let custom = base.join("custom_claude");
        fs::create_dir_all(&custom).unwrap();
        homes.claude_json_dir = custom.clone();
        homes.claude_config_dir = custom.clone();

        // Pre-populate a default `.claude.json` with fastsh already configured to prove
        // CLAUDE_CONFIG_DIR neither modifies it nor lets the hook treat default config as active.
        let default_json = homes.user_profile.join(".claude.json");
        let default_orig = r#"{"numStartups":1,"mcpServers":{"fastsh":{"command":"fastsh.exe","args":["mcp"]}}}"#;
        fs::write(&default_json, default_orig).unwrap();

        let claude_json = custom.join(".claude.json");
        fs::write(&claude_json, r#"{"numStartups":7}"#).unwrap();

        // Before install, custom dir lacks fastsh MCP so hook must fail open despite default dir having it.
        let bash_payload = r#"{"tool_name":"Bash","tool_input":{"command":"rg foo src"}}"#;
        assert_eq!(
            evaluate_pre_tool_use_hook_with_homes(HookHost::ClaudeCode, bash_payload, Some(&homes)),
            "{}"
        );

        let exe = std::env::current_exe().unwrap();
        let out = run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(out.contains("Claude Code"), "{out}");

        let cj: Value =
            serde_json::from_str(strip_bom(&fs::read_to_string(&claude_json).unwrap())).unwrap();
        assert_eq!(cj["numStartups"], 7);
        assert!(cj["mcpServers"]["fastsh"].is_object());

        let rule = custom.join("rules").join("fastsh.md");
        let settings = custom.join("settings.json");
        assert!(rule.is_file());
        assert!(fs::read_to_string(&settings).unwrap().contains("hook claude-code"));

        // Default locations stay completely untouched.
        assert_eq!(fs::read_to_string(&default_json).unwrap(), default_orig);
        assert!(!homes.user_profile.join(".claude").exists());

        // Hook enforces once fastsh MCP is configured in CLAUDE_CONFIG_DIR.
        let decision =
            evaluate_pre_tool_use_hook_with_homes(HookHost::ClaudeCode, bash_payload, Some(&homes));
        assert!(decision.contains("\"deny\""), "expected deny, got: {decision}");

        // Uninstall cleans only the custom dir and leaves the default `.claude.json` untouched.
        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("removed"), "{uout}");
        assert!(!rule.exists());
        assert!(!fs::read_to_string(&settings).unwrap().contains("hook claude-code"));
        let cj_after: Value =
            serde_json::from_str(strip_bom(&fs::read_to_string(&claude_json).unwrap())).unwrap();
        assert!(cj_after["mcpServers"].get("fastsh").is_none());
        assert_eq!(fs::read_to_string(&default_json).unwrap(), default_orig);
        assert_eq!(
            evaluate_pre_tool_use_hook_with_homes(HookHost::ClaudeCode, bash_payload, Some(&homes)),
            "{}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn codex_install_with_rules_writes_agents_md_and_tips_without_rules() {
        let (base, mut homes) = temp_homes("codex_rules");
        let custom_codex = base.join("custom_codex_home");
        fs::create_dir_all(&custom_codex).unwrap();
        homes.codex_home = custom_codex.clone();

        let cfg_path = custom_codex.join("config.toml");
        let agents_md = custom_codex.join("AGENTS.md");
        fs::write(&cfg_path, "model = \"o3\"\n").unwrap();
        fs::write(&agents_md, "# Existing Codex Rules\nKeep diffs focused.\n").unwrap();

        let exe = std::env::current_exe().unwrap();

        // Install without --with-rules writes config.toml and emits guidance toward --with-rules
        let no_rules_out = run_install_with_opts(&homes, &exe, false, None, false, false).unwrap();
        assert!(no_rules_out.contains("Codex CLI"), "{no_rules_out}");
        assert!(
            no_rules_out.contains("--with-rules"),
            "expected --with-rules tip in output:\n{no_rules_out}"
        );
        assert!(!has_marked_block(&agents_md, RULE_BLOCK_START));
        let cfg_txt = fs::read_to_string(&cfg_path).unwrap();
        assert!(cfg_txt.contains("[mcp_servers.fastsh]"));

        // Dry-run --with-rules previews AGENTS.md without mutating it
        let dry_rules_out = run_install_with_opts(&homes, &exe, true, None, true, false).unwrap();
        assert!(dry_rules_out.contains("AGENTS.md"), "{dry_rules_out}");
        assert!(!has_marked_block(&agents_md, RULE_BLOCK_START));

        // Live --with-rules writes marked fastsh block while preserving user rules, with no hook note
        let rules_out = run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(rules_out.contains("AGENTS.md"), "{rules_out}");
        let agents_txt = fs::read_to_string(&agents_md).unwrap();
        assert!(agents_txt.starts_with("# Existing Codex Rules\nKeep diffs focused."));
        assert!(has_marked_block(&agents_md, RULE_BLOCK_START));
        assert!(agents_txt.contains("Use `fastsh` MCP (`run`, `run_batch`, `session`)"));
        assert!(!agents_txt.contains("# allow-shell"));

        // Re-running --with-rules is idempotent (only one marked block)
        run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        let agents_again = fs::read_to_string(&agents_md).unwrap();
        assert_eq!(agents_again.matches(RULE_BLOCK_START).count(), 1);
        assert_eq!(agents_again.matches(RULE_BLOCK_END).count(), 1);

        // Uninstall strips ONLY the marked fastsh block and [mcp_servers.fastsh]
        run_uninstall_with_paths(&homes, false).unwrap();
        let agents_after = fs::read_to_string(&agents_md).unwrap();
        assert!(agents_after.contains("# Existing Codex Rules"));
        assert!(agents_after.contains("Keep diffs focused."));
        assert!(!has_marked_block(&agents_md, RULE_BLOCK_START));
        let cfg_after = fs::read_to_string(&cfg_path).unwrap();
        assert!(cfg_after.contains("model = \"o3\""));
        assert!(!cfg_after.contains("[mcp_servers.fastsh]"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_only_filters_agents_rules_and_hooks() {
        let (base, homes) = temp_homes("install_only");
        let exe = std::env::current_exe().unwrap();

        fs::create_dir_all(homes.user_profile.join(".gemini").join("config")).unwrap();
        fs::write(homes.user_profile.join(".claude.json"), "{}").unwrap();

        let only = vec!["claude-code".to_string()];
        let out = run_install_filtered(&homes, &exe, false, None, true, false, Some(&only)).unwrap();
        assert!(out.contains("skipped (not in --only)"), "{out}");
        assert!(homes.user_profile.join(".claude").join("rules").join("fastsh.md").is_file());
        assert!(!homes.user_profile.join(".gemini").join("config").join("mcp_config.json").exists());
        assert!(!homes.user_profile.join(".gemini").join("config").join("rules").join("fastsh.md").exists());
        assert!(!homes.user_profile.join(".gemini").join("config").join("hooks.json").exists());

        let bad = vec!["nonexistent-agent".to_string()];
        let err = run_install_filtered(&homes, &exe, true, None, false, true, Some(&bad)).unwrap_err();
        assert!(err.contains("unknown agent 'nonexistent-agent'"), "{err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_writes_physical_exe_path_when_appdata_is_virtualized() {
        let (base, homes) = temp_homes("msix_install");
        let oc_dir = homes.xdg_config.join("opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        let virt_exe = homes.local_appdata.join("fastsh").join("fastsh.exe");
        let phys_exe = homes
            .local_appdata
            .join("Packages")
            .join("Claude_pzs8sxrjxfjjc")
            .join("LocalCache")
            .join("Local")
            .join("fastsh")
            .join("fastsh.exe");
        fs::create_dir_all(phys_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(virt_exe.parent().unwrap()).unwrap();
        fs::write(&phys_exe, b"MZ").unwrap();
        fs::hard_link(&phys_exe, &virt_exe).unwrap();

        let only = vec!["opencode".to_string()];
        let out = run_install_filtered(&homes, &virt_exe, false, None, false, true, Some(&only)).unwrap();
        assert!(out.contains("is virtualized; agents will use"), "{out}");

        let cfg: Value = parse_json_str(&fs::read_to_string(oc_dir.join("opencode.json")).unwrap()).unwrap();
        assert_eq!(
            cfg["mcp"]["servers"]["fastsh"]["command"][0],
            phys_exe.to_string_lossy().as_ref()
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn devin_install_only_writes_shared_user_mcp_config_and_uninstall_keeps_siblings() {
        let (base, homes) = temp_homes("devin");
        let exe = std::env::current_exe().unwrap();
        #[cfg(windows)]
        let devin_dir = homes.appdata.join("devin");
        #[cfg(not(windows))]
        let devin_dir = homes.xdg_config.join("devin");
        fs::create_dir_all(&devin_dir).unwrap();
        let devin_cfg = devin_dir.join("mcp_config.json");
        fs::write(
            &devin_cfg,
            r#"{"mcpServers":{"rea":{"command":"node.exe","args":["rea.mjs","mcp"],"env":{"K":"V"}}}}"#,
        )
        .unwrap();

        let only = ["devin".to_string()];
        let out = run_install_filtered(&homes, &exe, false, None, false, false, Some(&only)).unwrap();
        assert!(out.contains("Devin") && out.contains("mcp_config.json"), "out: {out}");
        let val: Value = serde_json::from_str(&fs::read_to_string(&devin_cfg).unwrap()).unwrap();
        let fastsh = val["mcpServers"]["fastsh"].as_object().unwrap();
        assert!(fastsh["command"].as_str().unwrap().ends_with("fastsh.exe"));
        assert_eq!(fastsh["args"], json!(["mcp"]));
        assert!(!fastsh.contains_key("type"));
        assert_eq!(val["mcpServers"]["rea"]["env"]["K"], "V");
        assert!(detect_targets(&homes)
            .iter()
            .any(|t| t.id == "devin" && t.detected && is_target_configured(t)));

        run_uninstall_with_paths(&homes, false).unwrap();
        let after: Value = serde_json::from_str(&fs::read_to_string(&devin_cfg).unwrap()).unwrap();
        assert!(after["mcpServers"].get("fastsh").is_none());
        assert_eq!(after["mcpServers"]["rea"]["command"], "node.exe");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dsh_discovers_desktop_and_custom_profiles_honors_pinned_profile_and_rejects_traversal() {
        let (base, mut homes) = temp_homes("dsh_desktop_profiles");
        let dsh_profiles = homes.user_profile.join(".dsh").join("profiles");
        let web_dir = dsh_profiles.join("web");
        let desktop_dir = dsh_profiles.join("desktop");
        let custom_dir = dsh_profiles.join("work");
        fs::create_dir_all(&web_dir).unwrap();
        fs::create_dir_all(&desktop_dir).unwrap();
        fs::create_dir_all(&custom_dir).unwrap();

        let web_cfg = web_dir.join("cordis.patch.yml");
        let desktop_cfg = desktop_dir.join("cordis.patch.yml");
        let custom_cfg = custom_dir.join("cordis.patch.yml");
        fs::write(&web_cfg, "[]\n").unwrap();
        fs::write(&desktop_cfg, "[]\n").unwrap();
        fs::write(&custom_cfg, "[]\n").unwrap();

        let exe = std::env::current_exe().unwrap();

        // 1. Dynamic discovery finds web, desktop, and custom profiles + installs hooks for all.
        let only_dsh = ["dsh".to_string()];
        let out = run_install_filtered(&homes, &exe, false, None, true, false, Some(&only_dsh))
            .unwrap();
        assert!(out.contains("DSH Desktop"), "out: {out}");
        assert!(out.contains("DSH (work)"), "out: {out}");
        assert!(dsh_cordis_has_fastsh(&fs::read_to_string(&desktop_cfg).unwrap()));
        assert!(dsh_cordis_has_fastsh(&fs::read_to_string(&web_cfg).unwrap()));
        assert!(dsh_cordis_has_fastsh(&fs::read_to_string(&custom_cfg).unwrap()));
        assert!(dsh_guard_path(&desktop_cfg).is_file());
        assert!(dsh_guard_path(&custom_cfg).is_file());

        // 2. Uninstall removes fastsh from ALL discovered profiles even when dsh_profile is pinned.
        homes.dsh_profile = Some("desktop".to_string());
        run_uninstall_with_paths(&homes, false).unwrap();
        assert!(!dsh_cordis_has_fastsh(&fs::read_to_string(&desktop_cfg).unwrap()));
        assert!(!dsh_cordis_has_fastsh(&fs::read_to_string(&web_cfg).unwrap()));
        assert!(!dsh_cordis_has_fastsh(&fs::read_to_string(&custom_cfg).unwrap()));
        assert!(!dsh_guard_path(&desktop_cfg).exists());
        assert!(!dsh_guard_path(&custom_cfg).exists());

        // 3. Pinned profile (`DSH_PROFILE` / `--profile`) narrows install exclusively to `desktop`.
        let pinned_out = run_install_filtered(&homes, &exe, false, None, false, true, Some(&only_dsh))
            .unwrap();
        assert!(pinned_out.contains("DSH Desktop"), "out: {pinned_out}");
        assert!(dsh_cordis_has_fastsh(&fs::read_to_string(&desktop_cfg).unwrap()));
        assert!(!dsh_cordis_has_fastsh(&fs::read_to_string(&web_cfg).unwrap()));
        assert!(!dsh_cordis_has_fastsh(&fs::read_to_string(&custom_cfg).unwrap()));

        // 4. Traversal and illegal profile names are rejected.
        assert_eq!(validate_dsh_profile_name("../evil"), None);
        assert_eq!(validate_dsh_profile_name("a/b"), None);
        assert_eq!(validate_dsh_profile_name("a\\b"), None);
        assert_eq!(validate_dsh_profile_name(""), None);
        assert_eq!(validate_dsh_profile_name("desktop"), Some("desktop".to_string()));
        assert!(run_install_opts(true, None, false, true, None, Some("../evil")).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn antigravity_rule_and_hook_support_subagents_and_fastsh_cli_fallback() {
        let agy_rule = render_rule_content(true, false, true);
        assert!(agy_rule.contains("call_mcp_tool"), "{agy_rule}");
        assert!(agy_rule.contains("ServerName: \"fastsh\""), "{agy_rule}");
        assert!(agy_rule.contains("EnableMCPTools: true"), "{agy_rule}");
        assert!(agy_rule.contains("fastsh run"), "{agy_rule}");

        let claude_rule = render_rule_content(false, true, true);
        assert!(!claude_rule.contains("EnableMCPTools"), "{claude_rule}");

        let deny = deny_json(HookHost::Antigravity);
        assert!(deny.contains("call_mcp_tool"), "{deny}");
        assert!(deny.contains("fastsh run"), "{deny}");

        assert!(should_allow_native_shell("fastsh run \"rg foo src\"", false));
        assert!(should_allow_native_shell("& fastsh run \"echo ok\"", false));
        assert!(should_allow_native_shell("\"fastsh\" doctor", false));
        assert!(should_allow_native_shell(
            "& \"$env:LOCALAPPDATA\\fastsh\\fastsh.exe\" run \"echo ok\"",
            false
        ));
        assert!(!should_allow_native_shell("echo fastsh", false));
        assert!(!should_allow_native_shell("Get-ChildItem", false));
    }
}
