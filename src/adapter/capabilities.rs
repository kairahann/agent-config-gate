use crate::model::Runtime;

/// Pure data descriptor of a supported runtime profile's modeling capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeCapabilities {
    pub runtime: Runtime,
    pub slug: &'static str,
    pub default_profile: &'static str,
    pub supports_mcp_jsonc: bool,
    pub default_mcp_deferred: bool,
    pub supports_skills: bool,
    pub supports_user_dotdir: bool,
}

pub const ALL_SUPPORTED_RUNTIMES: &[Runtime] = &[
    Runtime::Antigravity,
    Runtime::Claude,
    Runtime::OpenCode,
    Runtime::Cursor,
    Runtime::Copilot,
];

impl Runtime {
    pub const fn capabilities(self) -> RuntimeCapabilities {
        match self {
            Runtime::Antigravity => RuntimeCapabilities {
                runtime: Runtime::Antigravity,
                slug: "antigravity",
                default_profile: "antigravity-2026.12",
                supports_mcp_jsonc: false,
                default_mcp_deferred: true,
                supports_skills: true,
                supports_user_dotdir: true,
            },
            Runtime::Claude => RuntimeCapabilities {
                runtime: Runtime::Claude,
                slug: "claude",
                default_profile: "claude-2026.12",
                supports_mcp_jsonc: false,
                default_mcp_deferred: true,
                supports_skills: true,
                supports_user_dotdir: true,
            },
            Runtime::OpenCode => RuntimeCapabilities {
                runtime: Runtime::OpenCode,
                slug: "opencode",
                default_profile: "opencode-2026.12",
                supports_mcp_jsonc: true,
                default_mcp_deferred: false,
                supports_skills: true,
                supports_user_dotdir: true,
            },
            Runtime::Cursor => RuntimeCapabilities {
                runtime: Runtime::Cursor,
                slug: "cursor",
                default_profile: "cursor-2026.12",
                supports_mcp_jsonc: true,
                default_mcp_deferred: false,
                supports_skills: false,
                supports_user_dotdir: true,
            },
            Runtime::Copilot => RuntimeCapabilities {
                runtime: Runtime::Copilot,
                slug: "copilot",
                default_profile: "copilot-2026.12",
                supports_mcp_jsonc: true,
                default_mcp_deferred: false,
                supports_skills: false,
                supports_user_dotdir: false,
            },
        }
    }
}
