#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonServerShape {
    /// `{ "command": "<exe>", "args": [...] }`
    Standard,
    /// `{ "type": "stdio", "command": "<exe>", "args": [...], "enabled": true }`
    TypedStdio,
    /// `{ "type": "local", "command": ["<exe>", ...args] }`
    LocalArgv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeBase {
    UserProfile,
    AppData,
    XdgConfig,
    HermesHome,
    CodexHome,
    /// Directory holding Claude Code's `.claude.json`: `CLAUDE_CONFIG_DIR` if set, else the user profile.
    ClaudeJsonDir,
    /// Claude Code config directory (`rules/`, `settings.json`): `CLAUDE_CONFIG_DIR` if set, else `~/.claude`.
    ClaudeConfigDir,
    PiAgentHome,
    OmpAgentHome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectMode {
    FileOrDir,
    FileOnly,
    /// Antigravity App (`~/.gemini/config`) vs IDE (`~/.gemini/antigravity`) precedence.
    AntigravityDual,
    /// DSH profiles (`web`, `tui`, `headless`).
    DshProfiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKindSpec {
    JsonServers {
        path: &'static [&'static str],
        shape: JsonServerShape,
        ensure_schema_version: Option<u64>,
    },
    TomlServers,
    DshCordisYaml,
    YamlMapServers {
        section: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentConfigSpec {
    pub label: &'static str,
    pub base: HomeBase,
    pub rel_dir: &'static [&'static str],
    /// Optional separate directory to check for directory existence when `FileOrDir` detection
    /// targets a parent dir (e.g., `Some(&[".zcode"])` for `zcode` whose config is in `.zcode/cli/config.json`).
    /// `None` checks `rel_dir`.
    pub detect_rel_dir: Option<&'static [&'static str]>,
    pub file_name: &'static str,
    /// Optional preferred alternate filename checked FIRST via `.is_file()` before falling back to `file_name`
    /// (e.g., `Some("opencode.jsonc")` checked before `"opencode.json"`).
    pub preferred_alt_file_name: Option<&'static str>,
    pub detect_mode: DetectMode,
    pub kind: ConfigKindSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMatcher {
    Exact(&'static str),
    Prefix(&'static str),
    Contains(&'static str),
}

impl ClientMatcher {
    pub fn matches(&self, low: &str) -> bool {
        match *self {
            Self::Exact(s) => low == s,
            Self::Prefix(p) => low.starts_with(p),
            Self::Contains(sub) => low.contains(sub),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeEnvRule {
    /// Prefix match on uppercased env var key; MUST NOT end with static suffixes (`_HOME`, `_DIR`, `_CONFIG`, `_API_KEY`, etc.),
    /// and suffix must match known runtime suffixes (`REQUIRE_AUTHENTICATED_UI_BOOTSTRAP`, `WORKSPACE_ROOT`, `ENTRYPOINT`, `SSE_PORT`, `CALLER`, `PID`, `CI`, `PROFILE`, `RUN_ID`, `TRACE_ID`, `THREAD_ID`, `SESSION*`, `AGENT*`, `SANDBOX*`, `CLI_SESSION*`).
    RuntimePrefix(&'static str),
    /// Exact key with exact trimmed value (e.g., `CLAUDECODE == "1"`).
    ExactVal { key: &'static str, val: &'static str },
    /// Exact key with non-empty value other than `"0"` (e.g., `PI_CODING_AGENT`).
    TruthyKey(&'static str),
    /// Exact key with any non-empty value (e.g., `PI_SESSION_ID`).
    NonEmptyKey(&'static str),
    /// Exact key whose lowercased value contains substring (e.g., `CHROME_DEVTOOLS_MCP_JS` contains `"antigravity"`).
    KeyValueContains { key: &'static str, substr: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleFormat {
    OwnedFile {
        always_on_frontmatter: bool,
        mcp_prefixed: bool,
    },
    MarkedBlock {
        mcp_prefixed: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentRuleSpec {
    pub base: HomeBase,
    pub rel_path: &'static [&'static str],
    pub format: RuleFormat,
    /// Optional extra guard (e.g., Antigravity IDE workflow requires `.gemini/antigravity` dir to exist).
    pub requires_dir: Option<(HomeBase, &'static [&'static str])>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentHookKind {
    JsonAntigravity,
    JsonClaudeCode,
    JsonZcode,
    DshGuard,
    PiGuardTs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentHookSpec {
    pub kind: AgentHookKind,
    pub base: HomeBase,
    pub rel_path: &'static [&'static str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    /// Default UI estimator preset (`Some("gemini")`, `Some("claude")`, `Some("chatgpt")`, or `None`).
    pub default_preset: Option<&'static str>,
    pub client_matchers: &'static [ClientMatcher],
    pub runtime_env_rules: &'static [RuntimeEnvRule],
    pub config: AgentConfigSpec,
    pub rules: &'static [AgentRuleSpec],
    pub hook: Option<AgentHookSpec>,
}

const MCP_SERVERS_PATH: &[&str] = &["mcpServers"];
const MCP_NESTED_SERVERS_PATH: &[&str] = &["mcp", "servers"];

/// Devin's user-level MCP file: `%APPDATA%\devin\mcp_config.json` on Windows,
/// `~/.config/devin/mcp_config.json` elsewhere.
const DEVIN_BASE: HomeBase = if cfg!(windows) {
    HomeBase::AppData
} else {
    HomeBase::XdgConfig
};

/// Canonical registry of all 15 supported coding agents.
/// Ordering matters: `claude-code` MUST precede `claude-desktop`, `devin` MUST precede `windsurf`,
/// and `oh-my-pi` MUST precede `pi`.
pub const AGENTS: &[AgentSpec] = &[
    // 1. Antigravity
    AgentSpec {
        id: "antigravity",
        display_name: "Antigravity",
        default_preset: Some("gemini"),
        client_matchers: &[
            ClientMatcher::Contains("antigravity"),
            ClientMatcher::Exact("agy"),
            ClientMatcher::Prefix("agy-"),
            ClientMatcher::Prefix("agy_"),
        ],
        runtime_env_rules: &[
            RuntimeEnvRule::RuntimePrefix("AGY_"),
            RuntimeEnvRule::RuntimePrefix("ANTIGRAVITY_"),
            RuntimeEnvRule::KeyValueContains {
                key: "CHROME_DEVTOOLS_MCP_JS",
                substr: "antigravity",
            },
        ],
        config: AgentConfigSpec {
            label: "Antigravity",
            base: HomeBase::UserProfile,
            rel_dir: &[".gemini", "config"],
            detect_rel_dir: None,
            file_name: "mcp_config.json",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::AntigravityDual,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[
            AgentRuleSpec {
                base: HomeBase::UserProfile,
                rel_path: &[".gemini", "config", "rules", "fastsh.md"],
                format: RuleFormat::OwnedFile {
                    always_on_frontmatter: true,
                    mcp_prefixed: false,
                },
                requires_dir: None,
            },
            AgentRuleSpec {
                base: HomeBase::UserProfile,
                rel_path: &[".gemini", "antigravity", "global_workflows", "fastsh.md"],
                format: RuleFormat::OwnedFile {
                    always_on_frontmatter: false,
                    mcp_prefixed: false,
                },
                requires_dir: Some((HomeBase::UserProfile, &[".gemini", "antigravity"])),
            },
        ],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::JsonAntigravity,
            base: HomeBase::UserProfile,
            rel_path: &[".gemini", "config", "hooks.json"],
        }),
    },
    // 2. Claude Code (ordered before claude-desktop)
    AgentSpec {
        id: "claude-code",
        display_name: "Claude Code",
        default_preset: Some("claude"),
        client_matchers: &[
            ClientMatcher::Contains("claude-code"),
            ClientMatcher::Contains("claude_code"),
            ClientMatcher::Contains("claude code"),
        ],
        runtime_env_rules: &[
            RuntimeEnvRule::RuntimePrefix("CLAUDE_CODE_"),
            RuntimeEnvRule::ExactVal {
                key: "CLAUDECODE",
                val: "1",
            },
        ],
        config: AgentConfigSpec {
            label: "Claude Code",
            base: HomeBase::ClaudeJsonDir,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: ".claude.json",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOnly,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::ClaudeConfigDir,
            rel_path: &["rules", "fastsh.md"],
            format: RuleFormat::OwnedFile {
                always_on_frontmatter: false,
                mcp_prefixed: false,
            },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::JsonClaudeCode,
            base: HomeBase::ClaudeConfigDir,
            rel_path: &["settings.json"],
        }),
    },
    // 3. Claude Desktop
    AgentSpec {
        id: "claude-desktop",
        display_name: "Claude Desktop",
        default_preset: Some("claude"),
        client_matchers: &[ClientMatcher::Contains("claude")],
        runtime_env_rules: &[],
        config: AgentConfigSpec {
            label: "Claude Desktop",
            base: HomeBase::AppData,
            rel_dir: &["Claude"],
            detect_rel_dir: None,
            file_name: "claude_desktop_config.json",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[],
        hook: None,
    },
    // 4. Cursor
    AgentSpec {
        id: "cursor",
        display_name: "Cursor",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("cursor")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("CURSOR_")],
        config: AgentConfigSpec {
            label: "Cursor",
            base: HomeBase::UserProfile,
            rel_dir: &[".cursor"],
            detect_rel_dir: None,
            file_name: "mcp.json",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[],
        hook: None,
    },
    // 5. Devin (Devin Desktop and Devin - Next share the Devin CLI user-level MCP file).
    //    Ordered before Windsurf so Devin Desktop runtime markers win over Windsurf/Codeium.
    AgentSpec {
        id: "devin",
        display_name: "Devin",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("devin")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("DEVIN_")],
        config: AgentConfigSpec {
            label: "Devin",
            base: DEVIN_BASE,
            rel_dir: &["devin"],
            detect_rel_dir: None,
            file_name: "mcp_config.json",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[],
        hook: None,
    },
    // 6. Windsurf
    AgentSpec {
        id: "windsurf",
        display_name: "Windsurf",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Contains("windsurf"),
            ClientMatcher::Contains("codeium"),
        ],
        runtime_env_rules: &[
            RuntimeEnvRule::RuntimePrefix("WINDSURF_"),
            RuntimeEnvRule::RuntimePrefix("CODEIUM_"),
        ],
        config: AgentConfigSpec {
            label: "Windsurf",
            base: HomeBase::UserProfile,
            rel_dir: &[".codeium", "windsurf"],
            detect_rel_dir: None,
            file_name: "mcp_config.json",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[],
        hook: None,
    },
    // 6. Codex CLI
    AgentSpec {
        id: "codex",
        display_name: "Codex CLI",
        default_preset: Some("chatgpt"),
        client_matchers: &[ClientMatcher::Contains("codex")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("CODEX_")],
        config: AgentConfigSpec {
            label: "Codex CLI",
            base: HomeBase::CodexHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "config.toml",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::TomlServers,
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::CodexHome,
            rel_path: &["AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                mcp_prefixed: false,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 7. ZCode
    AgentSpec {
        id: "zcode",
        display_name: "ZCode",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("zcode")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("ZCODE_")],
        config: AgentConfigSpec {
            label: "ZCode",
            base: HomeBase::UserProfile,
            rel_dir: &[".zcode", "cli"],
            detect_rel_dir: Some(&[".zcode"]),
            file_name: "config.json",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_NESTED_SERVERS_PATH,
                shape: JsonServerShape::TypedStdio,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::UserProfile,
            rel_path: &[".zcode", "AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                mcp_prefixed: false,
            },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::JsonZcode,
            base: HomeBase::UserProfile,
            rel_path: &[".zcode", "cli", "config.json"],
        }),
    },
    // 8. DSH
    AgentSpec {
        id: "dsh",
        display_name: "DSH",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Exact("dsh"),
            ClientMatcher::Prefix("dsh-"),
            ClientMatcher::Prefix("dsh_"),
            ClientMatcher::Contains("deepseek harness"),
            ClientMatcher::Contains("deepseek-harness"),
        ],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("DSH_")],
        config: AgentConfigSpec {
            label: "DSH",
            base: HomeBase::UserProfile,
            rel_dir: &[".dsh", "profiles"],
            detect_rel_dir: None,
            file_name: "cordis.patch.yml",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::DshProfiles,
            kind: ConfigKindSpec::DshCordisYaml,
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::UserProfile,
            rel_path: &[".dsh", "AGENTS.md"],
            format: RuleFormat::MarkedBlock { mcp_prefixed: true },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::DshGuard,
            base: HomeBase::UserProfile,
            rel_path: &[".dsh", "profiles"],
        }),
    },
    // 9. Grok
    AgentSpec {
        id: "grok",
        display_name: "Grok",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("grok")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("GROK_")],
        config: AgentConfigSpec {
            label: "Grok",
            base: HomeBase::UserProfile,
            rel_dir: &[".grok"],
            detect_rel_dir: None,
            file_name: "config.toml",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::TomlServers,
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::UserProfile,
            rel_path: &[".grok", "AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                mcp_prefixed: false,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 10. Hermes
    AgentSpec {
        id: "hermes",
        display_name: "Hermes",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("hermes")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("HERMES_")],
        config: AgentConfigSpec {
            label: "Hermes",
            base: HomeBase::HermesHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "config.yaml",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::YamlMapServers {
                section: "mcp_servers",
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::HermesHome,
            rel_path: &["SOUL.md"],
            format: RuleFormat::MarkedBlock {
                mcp_prefixed: false,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 11. OpenCode
    AgentSpec {
        id: "opencode",
        display_name: "OpenCode",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("opencode")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("OPENCODE_")],
        config: AgentConfigSpec {
            label: "OpenCode",
            base: HomeBase::XdgConfig,
            rel_dir: &["opencode"],
            detect_rel_dir: None,
            file_name: "opencode.json",
            preferred_alt_file_name: Some("opencode.jsonc"),
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_NESTED_SERVERS_PATH,
                shape: JsonServerShape::LocalArgv,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::XdgConfig,
            rel_path: &["opencode", "AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                mcp_prefixed: false,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 12. Muse
    AgentSpec {
        id: "muse",
        display_name: "Muse",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Exact("muse"),
            ClientMatcher::Prefix("muse-"),
            ClientMatcher::Prefix("muse_"),
            ClientMatcher::Contains("muse code"),
        ],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("MUSE_")],
        config: AgentConfigSpec {
            label: "Muse",
            base: HomeBase::XdgConfig,
            rel_dir: &["muse"],
            detect_rel_dir: None,
            file_name: "settings.json",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::TypedStdio,
                ensure_schema_version: Some(1),
            },
        },
        rules: &[],
        hook: None,
    },
    // 13. Oh-My-Pi (ordered before pi)
    AgentSpec {
        id: "oh-my-pi",
        display_name: "Oh-My-Pi",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Exact("omp"),
            ClientMatcher::Prefix("omp-"),
            ClientMatcher::Prefix("omp_"),
            ClientMatcher::Contains("oh-my-pi"),
            ClientMatcher::Contains("oh my pi"),
        ],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("OMP_")],
        config: AgentConfigSpec {
            label: "Oh-My-Pi",
            base: HomeBase::OmpAgentHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "mcp.json",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::OmpAgentHome,
            rel_path: &["AGENTS.md"],
            format: RuleFormat::MarkedBlock { mcp_prefixed: true },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::PiGuardTs,
            base: HomeBase::OmpAgentHome,
            rel_path: &["extensions", "fastsh-guard.ts"],
        }),
    },
    // 14. Pi
    AgentSpec {
        id: "pi",
        display_name: "Pi",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Exact("pi"),
            ClientMatcher::Prefix("pi-"),
            ClientMatcher::Prefix("pi_"),
            ClientMatcher::Contains("pi coding agent"),
        ],
        runtime_env_rules: &[
            RuntimeEnvRule::TruthyKey("PI_CODING_AGENT"),
            RuntimeEnvRule::RuntimePrefix("PI_SESSION_"),
            RuntimeEnvRule::NonEmptyKey("PI_SESSION_ID"),
        ],
        config: AgentConfigSpec {
            label: "Pi",
            base: HomeBase::PiAgentHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "mcp.json",
            preferred_alt_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::PiAgentHome,
            rel_path: &["AGENTS.md"],
            format: RuleFormat::MarkedBlock { mcp_prefixed: true },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::PiGuardTs,
            base: HomeBase::PiAgentHome,
            rel_path: &["extensions", "fastsh-guard.ts"],
        }),
    },
];

pub fn find_agent(id: &str) -> Option<&'static AgentSpec> {
    AGENTS.iter().find(|a| a.id == id)
}

pub fn display_name(id: &str) -> &'static str {
    if id == "cli" {
        return "CLI";
    }
    find_agent(id).map(|a| a.display_name).unwrap_or("Other")
}

pub fn default_preset(id: &str) -> Option<&'static str> {
    find_agent(id).and_then(|a| a.default_preset)
}

pub fn normalize_client(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() {
        return "other".to_string();
    }
    if low == "cli" || low == "fastsh-cli" {
        return "cli".to_string();
    }
    for agent in AGENTS {
        if agent.client_matchers.iter().any(|m| m.matches(&low)) {
            return agent.id.to_string();
        }
    }
    "other".to_string()
}

pub fn is_static_env_key(key_upper: &str) -> bool {
    const STATIC_SUFFIXES: &[&str] = &[
        "_HOME",
        "_DIR",
        "_CONFIG",
        "_CONFIG_DIR",
        "_CONFIG_PATH",
        "_PATH",
        "_FILE",
        "_API_KEY",
        "_KEY",
        "_TOKEN",
        "_SECRET",
        "_URL",
        "_BASE_URL",
        "_ENDPOINT",
        "_MODEL",
        "_BIN",
        "_EXE",
    ];
    STATIC_SUFFIXES.iter().any(|s| key_upper.ends_with(s))
}

fn has_runtime_marker(vars: &[(String, String)], prefix: &str) -> bool {
    vars.iter().any(|(k, v)| {
        if v.trim().is_empty() {
            return false;
        }
        let up = k.to_ascii_uppercase();
        if !up.starts_with(prefix) || is_static_env_key(&up) {
            return false;
        }
        let rest = &up[prefix.len()..];
        rest == "REQUIRE_AUTHENTICATED_UI_BOOTSTRAP"
            || rest == "WORKSPACE_ROOT"
            || rest == "ENTRYPOINT"
            || rest == "SSE_PORT"
            || rest == "CALLER"
            || rest == "PID"
            || rest == "CI"
            || rest == "PROFILE"
            || rest == "RUN_ID"
            || rest == "TRACE_ID"
            || rest == "THREAD_ID"
            || rest.starts_with("SESSION")
            || rest.starts_with("AGENT")
            || rest.starts_with("SANDBOX")
            || rest.starts_with("CLI_SESSION")
    })
}

fn matches_runtime_env_rule(vars: &[(String, String)], rule: RuntimeEnvRule) -> bool {
    match rule {
        RuntimeEnvRule::RuntimePrefix(prefix) => has_runtime_marker(vars, prefix),
        RuntimeEnvRule::ExactVal { key, val } => vars
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(key) && v.trim() == val),
        RuntimeEnvRule::TruthyKey(key) => vars.iter().any(|(k, v)| {
            let trimmed = v.trim();
            k.eq_ignore_ascii_case(key) && !trimmed.is_empty() && trimmed != "0"
        }),
        RuntimeEnvRule::NonEmptyKey(key) => vars
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(key) && !v.trim().is_empty()),
        RuntimeEnvRule::KeyValueContains { key, substr } => vars.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case(key) && v.to_ascii_lowercase().contains(substr)
        }),
    }
}

pub fn resolve_mcp_client_with_env(
    raw: &str,
    envs: impl IntoIterator<Item = (String, String)>,
) -> String {
    let norm = normalize_client(raw);
    if norm != "other" {
        return norm;
    }
    let vars: Vec<(String, String)> = envs.into_iter().collect();
    for agent in AGENTS {
        if agent
            .runtime_env_rules
            .iter()
            .any(|rule| matches_runtime_env_rule(&vars, *rule))
        {
            return agent.id.to_string();
        }
    }
    "other".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_has_15_unique_agents_in_canonical_order() {
        assert_eq!(AGENTS.len(), 15);
        let ids: Vec<&str> = AGENTS.iter().map(|a| a.id).collect();
        assert_eq!(
            ids,
            vec![
                "antigravity",
                "claude-code",
                "claude-desktop",
                "cursor",
                "devin",
                "windsurf",
                "codex",
                "zcode",
                "dsh",
                "grok",
                "hermes",
                "opencode",
                "muse",
                "oh-my-pi",
                "pi",
            ]
        );

        let unique_ids: HashSet<&str> = ids.iter().copied().collect();
        assert_eq!(unique_ids.len(), 15);

        let unique_names: HashSet<&str> = AGENTS.iter().map(|a| a.display_name).collect();
        assert_eq!(unique_names.len(), 15);
    }

    #[test]
    fn no_runtime_env_rule_uses_static_env_suffix() {
        for agent in AGENTS {
            for rule in agent.runtime_env_rules {
                match *rule {
                    RuntimeEnvRule::RuntimePrefix(prefix) => {
                        let trimmed = prefix.trim_end_matches('_');
                        assert!(
                            !is_static_env_key(&prefix.to_ascii_uppercase())
                                && !is_static_env_key(&trimmed.to_ascii_uppercase()),
                            "agent {} has static-looking RuntimePrefix {prefix}",
                            agent.id
                        );
                    }
                    RuntimeEnvRule::ExactVal { key, .. }
                    | RuntimeEnvRule::TruthyKey(key)
                    | RuntimeEnvRule::NonEmptyKey(key)
                    | RuntimeEnvRule::KeyValueContains { key, .. } => {
                        assert!(
                            !is_static_env_key(&key.to_ascii_uppercase()),
                            "agent {} has static env rule key {key}",
                            agent.id
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn resolve_mcp_client_ignores_static_vars_and_detects_runtime_vars() {
        let static_only = vec![
            ("CODEX_HOME".to_string(), "C:\\codex".to_string()),
            ("CLAUDE_CONFIG_DIR".to_string(), "C:\\claude-cfg".to_string()),
            ("HERMES_HOME".to_string(), "C:\\hermes".to_string()),
            ("GROK_API_KEY".to_string(), "sk-test".to_string()),
            ("OPENCODE_CONFIG".to_string(), "opencode.json".to_string()),
            ("PI_CODING_AGENT_DIR".to_string(), "C:\\pi".to_string()),
            ("PI_CODING_AGENT".to_string(), "0".to_string()),
            ("CLAUDECODE".to_string(), "0".to_string()),
            ("CURSOR_CONFIG_PATH".to_string(), "mcp.json".to_string()),
        ];
        assert_eq!(resolve_mcp_client_with_env("", static_only), "other");

        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![("CLAUDE_CODE_ENTRYPOINT".to_string(), "cli".to_string())],
            ),
            "claude-code"
        );
        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![("CODEX_THREAD_ID".to_string(), "t1".to_string())],
            ),
            "codex"
        );
        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![("PI_CODING_AGENT".to_string(), "1".to_string())],
            ),
            "pi"
        );
        // OpenMP runtime vars (`OMP_NUM_THREADS`) must NOT trigger Oh-My-Pi attribution; runtime session vars DO.
        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![
                    ("OMP_NUM_THREADS".to_string(), "8".to_string()),
                    ("OMP_PROC_BIND".to_string(), "true".to_string()),
                ],
            ),
            "other"
        );
        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![("OMP_SESSION_ID".to_string(), "abc".to_string())],
            ),
            "oh-my-pi"
        );
        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![(
                    "CHROME_DEVTOOLS_MCP_JS".to_string(),
                    "C:\\tools\\Antigravity\\mcp.js".to_string()
                )],
            ),
            "antigravity"
        );
    }

    #[test]
    fn client_normalization_precedence_and_helpers() {
        assert_eq!(normalize_client("Claude Code"), "claude-code");
        assert_eq!(normalize_client("claude_code_cli"), "claude-code");
        assert_eq!(normalize_client("Claude Desktop"), "claude-desktop");
        assert_eq!(normalize_client("agy"), "antigravity");
        assert_eq!(normalize_client("agy-cli"), "antigravity");
        assert_eq!(normalize_client("fastsh-cli"), "cli");
        assert_eq!(normalize_client("omp"), "oh-my-pi");
        assert_eq!(normalize_client("oh-my-pi"), "oh-my-pi");
        assert_eq!(normalize_client("omp-cli"), "oh-my-pi");
        assert_eq!(normalize_client("unknown-host"), "other");

        assert_eq!(display_name("cli"), "CLI");
        assert_eq!(display_name("codex"), "Codex CLI");
        assert_eq!(display_name("missing"), "Other");

        assert_eq!(default_preset("antigravity"), Some("gemini"));
        assert_eq!(default_preset("claude-code"), Some("claude"));
        assert_eq!(default_preset("claude-desktop"), Some("claude"));
        assert_eq!(default_preset("codex"), Some("chatgpt"));
        assert_eq!(default_preset("cursor"), None);

        assert_eq!(
            find_agent("zcode").unwrap().config.detect_rel_dir,
            Some(&[".zcode"][..])
        );
        assert_eq!(
            find_agent("opencode").unwrap().config.preferred_alt_file_name,
            Some("opencode.jsonc")
        );
    }
}
