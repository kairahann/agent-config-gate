use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Runtime {
    Antigravity,
    Claude,
    OpenCode,
    Cursor,
    Copilot,
}

impl Runtime {
    pub fn as_str(self) -> &'static str {
        match self {
            Runtime::Antigravity => "antigravity",
            Runtime::Claude => "claude",
            Runtime::OpenCode => "opencode",
            Runtime::Cursor => "cursor",
            Runtime::Copilot => "copilot",
        }
    }

    pub fn default_profile(self) -> &'static str {
        match self {
            Runtime::Antigravity => "antigravity-2026.12",
            Runtime::Claude => "claude-2026.12",
            Runtime::OpenCode => "opencode-2026.12",
            Runtime::Cursor => "cursor-2026.12",
            Runtime::Copilot => "copilot-2026.12",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeSelect {
    Auto,
    Explicit(Runtime),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Effective,
    User,
    Project,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    User,
    Project,
    Effective,
}

impl Layer {
    pub fn as_str(self) -> &'static str {
        match self {
            Layer::User => "user",
            Layer::Project => "project",
            Layer::Effective => "effective",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathBase {
    Project,
    Root,
    Home,
}

impl PathBase {
    pub fn as_str(self) -> &'static str {
        match self {
            PathBase::Project => "project",
            PathBase::Root => "root",
            PathBase::Home => "home",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completeness {
    Complete,
    Incomplete,
}

impl Completeness {
    pub fn as_str(self) -> &'static str {
        match self {
            Completeness::Complete => "complete",
            Completeness::Incomplete => "incomplete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Error,
    Warn,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warn => "warn",
            Severity::Info => "info",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "error" => Some(Severity::Error),
            "warn" => Some(Severity::Warn),
            "info" => Some(Severity::Info),
            _ => None,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Severity::Error => 3,
            Severity::Warn => 2,
            Severity::Info => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Budget,
    Duplication,
    Collision,
    Mcp,
    Reference,
    Gating,
    Leak,
    Frontmatter,
    Security,
    Import,
    DeadCode,
    Truncation,
    Hygiene,
    Policy,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Budget => "budget",
            Category::Duplication => "duplication",
            Category::Collision => "collision",
            Category::Mcp => "mcp",
            Category::Reference => "reference",
            Category::Gating => "gating",
            Category::Leak => "leak",
            Category::Frontmatter => "frontmatter",
            Category::Security => "security",
            Category::Import => "import",
            Category::DeadCode => "dead_code",
            Category::Truncation => "truncation",
            Category::Hygiene => "hygiene",
            Category::Policy => "policy",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SavingsScope {
    Prefix,
    OnDemand,
    None,
}

impl SavingsScope {
    pub fn as_str(self) -> &'static str {
        match self {
            SavingsScope::Prefix => "prefix",
            SavingsScope::OnDemand => "on_demand",
            SavingsScope::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SkipCode {
    FileTooLarge,
    SymlinkSkipped,
    NonRegularFile,
    InvalidUtf8,
    MalformedTargetJson,
    DuplicateJsonKey,
    LoneSurrogate,
    JsonDepthCap,
    JsonItemsCap,
    AcMatchCapReached,
    MaxFilesCap,
    MaxTotalBytesCap,
    MaxDepthCap,
    InconsistentSnapshot,
    UnreadableFile,
    CloudPlaceholderSkipped,
    McpDisabledByFlag,
    IncompleteRemoteInstructions,
    UnsupportedFrontmatterSyntax,
    ShellWrapperHook,
    MixedOpencodeV1V2Schema,
    ExternalImportDisallowed,
    UnsupportedManifestInherits,
}

impl SkipCode {
    pub fn as_str(self) -> &'static str {
        match self {
            SkipCode::FileTooLarge => "file_too_large",
            SkipCode::SymlinkSkipped => "symlink_skipped",
            SkipCode::NonRegularFile => "non_regular_file",
            SkipCode::InvalidUtf8 => "invalid_utf8",
            SkipCode::MalformedTargetJson => "malformed_target_json",
            SkipCode::DuplicateJsonKey => "duplicate_json_key",
            SkipCode::LoneSurrogate => "lone_surrogate",
            SkipCode::JsonDepthCap => "json_depth_cap",
            SkipCode::JsonItemsCap => "json_items_cap",
            SkipCode::AcMatchCapReached => "ac_match_cap_reached",
            SkipCode::MaxFilesCap => "max_files_cap",
            SkipCode::MaxTotalBytesCap => "max_total_bytes_cap",
            SkipCode::MaxDepthCap => "max_depth_cap",
            SkipCode::InconsistentSnapshot => "inconsistent_snapshot",
            SkipCode::UnreadableFile => "unreadable_file",
            SkipCode::CloudPlaceholderSkipped => "cloud_placeholder_skipped",
            SkipCode::McpDisabledByFlag => "mcp_disabled_by_flag",
            SkipCode::IncompleteRemoteInstructions => "incomplete_remote_instructions",
            SkipCode::UnsupportedFrontmatterSyntax => "unsupported_frontmatter_syntax",
            SkipCode::ShellWrapperHook => "shell_wrapper_hook",
            SkipCode::MixedOpencodeV1V2Schema => "mixed_opencode_v1_v2_schema",
            SkipCode::ExternalImportDisallowed => "external_import_disallowed",
            SkipCode::UnsupportedManifestInherits => "unsupported_manifest_inherits",
        }
    }

    pub fn is_security_relevant(self) -> bool {
        matches!(
            self,
            SkipCode::FileTooLarge
                | SkipCode::SymlinkSkipped
                | SkipCode::NonRegularFile
                | SkipCode::InvalidUtf8
                | SkipCode::MalformedTargetJson
                | SkipCode::DuplicateJsonKey
                | SkipCode::LoneSurrogate
                | SkipCode::JsonDepthCap
                | SkipCode::JsonItemsCap
                | SkipCode::AcMatchCapReached
                | SkipCode::MaxFilesCap
                | SkipCode::MaxTotalBytesCap
                | SkipCode::MaxDepthCap
                | SkipCode::InconsistentSnapshot
                | SkipCode::UnreadableFile
                | SkipCode::CloudPlaceholderSkipped
        )
    }
}

/// 1-based inclusive lines; 1-based unicodeCodePoints columns (`start_col` inclusive, `end_col` exclusive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Range {
    pub start_line: usize,
    pub end_line: usize,
    pub start_col: usize,
    pub end_col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelatedLocation {
    pub file: String,
    pub range: Option<Range>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSpan {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub fingerprint: String,
    pub severity: Severity,
    pub category: Category,
    pub layer: Layer,
    pub file: Option<String>,
    pub range: Option<Range>,
    pub related_locations: Vec<RelatedLocation>,
    pub matched_bytes: u64,
    pub est_save_bytes: u64,
    pub savings_scope: SavingsScope,
    pub message: String,
    pub suggestion: String,
    pub suppressed: bool,
    pub byte_span: Option<ByteSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkipEntry {
    pub code: SkipCode,
    pub file: Option<String>,
    pub reason: String,
    pub security_relevant: bool,
}

impl SkipEntry {
    pub fn new(code: SkipCode, file: Option<String>, reason: impl Into<String>) -> Self {
        Self {
            code,
            file,
            reason: reason.into(),
            security_relevant: code.is_security_relevant(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Budget {
    pub modeled_prefix_bytes: u64,
    pub normalized_fm_bytes: u64,
    pub raw_file_bytes: u64,
    pub rule_bytes: u64,
    pub import_bytes: u64,
    pub active_skill_modeled_bytes: u64,
    pub agent_modeled_bytes: u64,
    pub on_demand_body_bytes: u64,
    pub est_total_save_bytes: u64,
    pub est_on_demand_save_bytes: u64,
    pub mcp_configured_active_count: u64,
    pub mcp_deferred_by_default: bool,
    pub mcp_static_est_token_range: [u64; 2],
}

#[derive(Debug, Clone, PartialEq)]
pub struct Scenarios {
    pub proxy_tokenizer: String,
    pub cold_proxy_tokens_per_turn: u64,
    pub window_tokens_scenario: u64,
    pub window_percent_scenario: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareReport {
    pub baseline_file: String,
    pub baseline_schema_version: String,
    pub modeled_prefix_bytes_delta: i64,
    pub findings_added: u64,
    pub findings_removed: u64,
    pub findings_persisted: u64,
    pub findings_escalated: u64,
    pub daily_proxy_tokens_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportTruncation {
    pub omitted_findings: usize,
    pub omitted_skips: usize,
    pub omitted_sources: usize,
    pub omitted_by_rule: std::collections::BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanReport {
    pub schema_version: String,
    pub tool_version: String,
    pub runtime: Runtime,
    pub runtime_profile: String,
    pub path_base: PathBase,
    pub completeness: Completeness,
    pub unmeasured_sources: Vec<String>,
    pub skips: Vec<SkipEntry>,
    pub suppressed_count: u64,
    pub budget: Budget,
    pub scenarios: Scenarios,
    pub findings: Vec<Finding>,
    pub compare: Option<CompareReport>,
    pub truncation: Option<ReportTruncation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    RuleRoot,
    RuleScoped,
    Skill,
    Agent,
    Reference,
    McpConfig,
    HooksConfig,
    Manifest,
    Settings,
    Memory,
    OtherSecurity,
}

#[derive(Debug, Clone)]
pub struct LoadedFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub boundary_root: PathBuf,
    pub layer: Layer,
    pub kind: ArtifactKind,
    pub raw_bytes_len: u64,
    pub content: String,
    pub line_count: usize,
}

#[derive(Debug, Clone)]
pub struct FrontmatterData {
    pub raw_normalized_bytes: u64,
    pub end_line: usize,
    pub body_byte_offset: usize,
    pub scalars: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub enum FrontmatterState {
    Absent,
    Parsed(FrontmatterData),
    Malformed { line: usize, reason: String },
    UnsupportedSubset { line: usize, reason: String },
}

#[derive(Debug, Clone)]
pub struct RuleArtifact {
    pub file: LoadedFile,
    pub frontmatter: FrontmatterState,
    pub trigger: Option<String>,
    pub is_always_on: bool,
    pub modeled_bytes: u64,
    pub expanded_raw_bytes: u64,
    pub import_normalized_bytes: u64,
    pub include_issues: Vec<IncludeIssue>,
}

#[derive(Debug, Clone)]
pub struct IncludeIssue {
    pub kind: IncludeIssueKind,
    pub source_file: String,
    pub line: usize,
    pub col: usize,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncludeIssueKind {
    MissingLocal,
    Cycle,
    CapReached,
    ExternalDisallowed,
}

#[derive(Debug, Clone)]
pub struct SkillArtifact {
    pub file: LoadedFile,
    pub frontmatter: FrontmatterState,
    pub folder_name: String,
    pub advertised: bool,
    pub disable_model_invocation: bool,
    pub user_invocable: bool,
    pub description_chars: usize,
    pub when_to_use_chars: usize,
    pub modeled_startup_bytes: u64,
    pub on_demand_body_bytes: u64,
    pub body_line_count: usize,
    pub include_issues: Vec<IncludeIssue>,
}

#[derive(Debug, Clone)]
pub struct ContextIr {
    pub runtime: Runtime,
    pub runtime_profile: String,
    pub path_base: PathBase,
    pub project_root: PathBuf,
    pub user_root: Option<PathBuf>,
    pub user_home: Option<PathBuf>,
    pub rules: Vec<RuleArtifact>,
    pub skills: Vec<SkillArtifact>,
    pub other_files: Vec<LoadedFile>,
    pub included_files: Vec<LoadedFile>,
    pub primary_included_depths: Vec<usize>,
    pub config_include_issues: Vec<(Layer, IncludeIssue)>,
    pub security_union_files: Vec<LoadedFile>,
    pub skips: Vec<SkipEntry>,
    pub unmeasured_sources: Vec<String>,
    pub mcp_configured_active_count: u64,
    pub mcp_deferred_by_default: bool,
    pub mcp_static_est_token_range: [u64; 2],
    pub agent_modeled_bytes: u64,
    pub claude_skill_max_desc_chars: usize,
    pub claude_commands: Vec<String>,
    pub forced_incomplete: bool,
    pub total_discovered_candidates: usize,
}

#[derive(Debug, Clone)]
pub struct AppError {
    pub code: &'static str,
    pub message: String,
}

impl AppError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
