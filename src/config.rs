use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::fs_safe;
use crate::model::{AppError, Category, Finding, Layer, SavingsScope, Severity};
use crate::parse::ac::AhoCorasick;
use crate::parse::json::{parse_json, JsonMode, JsonNode};

const KNOWN_RULE_IDS: &[&str] = &[
    "R01", "R02", "R03", "R04", "R04a", "R05", "R06", "R07", "R08", "R08a", "R08b", "R09", "R09a",
    "R09b", "R09c", "R09d", "R09e", "R09f", "R10", "R11", "R12", "R12a", "R12b", "R12c", "R13",
    "R13a", "R13b", "R14",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigTrust {
    TrustedOutOfBand,
    UntrustedInTree,
}

#[derive(Debug, Clone)]
pub struct BudgetsConfig {
    pub max_active_bytes: u64,
    pub max_skill_fm_bytes: u64,
    pub max_skill_body_preload_bytes: u64,
    pub max_skill_body_hard_bytes: u64,
    pub max_skill_body_hard_lines: usize,
    pub max_active_mcp_servers: u64,
    pub max_mcp_est_tokens: u64,
    pub r13_warn_bullets: usize,
    pub r13_info_bullets: usize,
}

impl Default for BudgetsConfig {
    fn default() -> Self {
        Self {
            max_active_bytes: 7_500,
            max_skill_fm_bytes: 220,
            max_skill_body_preload_bytes: 24_000,
            max_skill_body_hard_bytes: 46_080,
            max_skill_body_hard_lines: 800,
            max_active_mcp_servers: 8,
            max_mcp_est_tokens: 12_000,
            r13_warn_bullets: 120,
            r13_info_bullets: 60,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AcgConfig {
    pub budgets: BudgetsConfig,
    pub disabled_rules: BTreeSet<String>,
    pub severity_overrides: BTreeMap<String, Severity>,
    pub r06_rare_keywords: Vec<String>,
    pub r07_cross_runtime_literals: Vec<String>,
    pub r09_allowlisted_files: BTreeSet<String>,
    pub r14_forbidden_literals: Vec<String>,
    pub r14_case_sensitive: bool,
    pub allow_external_imports: bool,
    pub trust: ConfigTrust,
}

impl Default for AcgConfig {
    fn default() -> Self {
        Self {
            budgets: BudgetsConfig::default(),
            disabled_rules: BTreeSet::new(),
            severity_overrides: BTreeMap::new(),
            r06_rare_keywords: vec![
                "docx".into(),
                "pdf".into(),
                "pptx".into(),
                "xlsx".into(),
                "terraform".into(),
                "kubernetes".into(),
                "migration".into(),
                "billing".into(),
            ],
            r07_cross_runtime_literals: Vec::new(),
            r09_allowlisted_files: BTreeSet::new(),
            r14_forbidden_literals: Vec::new(),
            r14_case_sensitive: false,
            allow_external_imports: false,
            trust: ConfigTrust::TrustedOutOfBand,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: AcgConfig,
    pub warnings: Vec<Finding>,
}

pub fn load_config(
    explicit_path: Option<&Path>,
    project_root: &Path,
) -> Result<LoadedConfig, AppError> {
    if let Some(path) = explicit_path {
        let raw = fs_safe::read_bounded_utf8_no_symlink(
            path,
            "config_read_failed",
            "explicit --config file",
        )?;
        return parse_and_validate_config(&raw, ConfigTrust::TrustedOutOfBand);
    }

    let in_tree = project_root.join("acg.config.json");
    if fs::symlink_metadata(&in_tree).is_ok() {
        let raw = fs_safe::read_bounded_utf8_no_symlink(
            &in_tree,
            "config_read_failed",
            "in-tree acg.config.json",
        )?;
        return parse_and_validate_config(&raw, ConfigTrust::UntrustedInTree);
    }

    Ok(LoadedConfig {
        config: AcgConfig::default(),
        warnings: Vec::new(),
    })
}

pub fn parse_and_validate_config(raw: &str, trust: ConfigTrust) -> Result<LoadedConfig, AppError> {
    let stripped = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let root = parse_json(stripped, JsonMode::Strict).map_err(|e| {
        AppError::new(
            "invalid_config_json",
            format!(
                "Invalid acg.config.json at {}:{}: {}",
                e.line, e.col, e.message
            ),
        )
    })?;

    let map = root.as_object().ok_or_else(|| {
        AppError::new(
            "invalid_config_schema",
            "acg.config.json root must be a JSON object.",
        )
    })?;

    let mut cfg = AcgConfig {
        trust,
        ..AcgConfig::default()
    };
    let mut warnings = Vec::new();

    // configVersion required and must be "1.0"
    let ver = map
        .get("configVersion")
        .and_then(JsonNode::as_str)
        .ok_or_else(|| {
            AppError::new(
                "invalid_config_version",
                "acg.config.json requires string field configVersion=\"1.0\".",
            )
        })?;
    if ver != "1.0" {
        return Err(AppError::new(
            "unsupported_config_version",
            "Unsupported configVersion in acg.config.json; expected '1.0'.",
        ));
    }

    for (key, node) in map {
        match key.as_str() {
            "configVersion" => {}
            "budgets" => parse_budgets(node, &mut cfg.budgets)?,
            "rules" => parse_rules_section(node, &mut cfg)?,
            "r06RareKeywords" => cfg.r06_rare_keywords = parse_string_list(node, key)?,
            "r07CrossRuntimeLiterals" => {
                let items = parse_string_list(node, key)?;
                if !items.is_empty() {
                    AhoCorasick::build(&items, true).map_err(|msg| {
                        AppError::new(
                            "invalid_config_r07",
                            format!("r07CrossRuntimeLiterals exceeds matcher caps: {msg}"),
                        )
                    })?;
                }
                cfg.r07_cross_runtime_literals = items;
            }
            "r09AllowlistedFiles" => {
                let items = parse_string_list(node, key)?;
                if !items.is_empty() {
                    if trust == ConfigTrust::UntrustedInTree {
                        warnings.push(Finding {
                            rule_id: "R09".to_string(),
                            fingerprint: String::new(),
                            severity: Severity::Warn,
                            category: Category::Security,
                            layer: Layer::Project,
                            file: Some("acg.config.json".to_string()),
                            range: Some(node.range),
                            related_locations: Vec::new(),
                            matched_bytes: 0,
                            est_save_bytes: 0,
                            savings_scope: SavingsScope::None,
                            message: "Untrusted in-tree acg.config.json attempted to set r09AllowlistedFiles (untrusted_r09_config_ignored); ignored.".to_string(),
                            suggestion: "Pass R09 allowlists only through an explicit out-of-band --config file from the protected base branch.".to_string(),
                            suppressed: false,
                            byte_span: None,
                        });
                    } else {
                        for item in items {
                            cfg.r09_allowlisted_files.insert(item.replace('\\', "/"));
                        }
                    }
                }
            }
            "r14ForbiddenLiterals" => {
                let items = parse_string_list(node, key)?;
                let mut seen = BTreeSet::new();
                for item in &items {
                    if item.is_empty() {
                        return Err(AppError::new(
                            "invalid_config_r14",
                            "r14ForbiddenLiterals must not contain empty strings.",
                        ));
                    }
                    if !seen.insert(item.clone()) {
                        return Err(AppError::new(
                            "invalid_config_r14",
                            "r14ForbiddenLiterals must not contain duplicate entries.",
                        ));
                    }
                }
                cfg.r14_forbidden_literals = items;
            }
            "r14CaseSensitive" => {
                cfg.r14_case_sensitive = node.as_bool().ok_or_else(|| {
                    AppError::new("invalid_config_type", "r14CaseSensitive must be a boolean.")
                })?;
            }
            "allowExternalImports" => {
                let allow = node.as_bool().ok_or_else(|| {
                    AppError::new(
                        "invalid_config_type",
                        "allowExternalImports must be a boolean.",
                    )
                })?;
                if allow {
                    if trust == ConfigTrust::UntrustedInTree {
                        warnings.push(Finding {
                            rule_id: "R09".to_string(),
                            fingerprint: String::new(),
                            severity: Severity::Warn,
                            category: Category::Security,
                            layer: Layer::Project,
                            file: Some("acg.config.json".to_string()),
                            range: Some(node.range),
                            related_locations: Vec::new(),
                            matched_bytes: 0,
                            est_save_bytes: 0,
                            savings_scope: SavingsScope::None,
                            message: "Untrusted in-tree acg.config.json attempted to enable allowExternalImports (untrusted_r09_config_ignored); ignored.".to_string(),
                            suggestion: "Enable allowExternalImports only through an explicit out-of-band --config file.".to_string(),
                            suppressed: false,
                            byte_span: None,
                        });
                    } else {
                        cfg.allow_external_imports = true;
                    }
                }
            }
            _ => {
                return Err(AppError::new(
                    "unknown_config_key",
                    format!(
                        "Unknown top-level key at line {} in acg.config.json.",
                        node.range.start_line
                    ),
                ));
            }
        }
    }

    // Validate r14 literals against Aho-Corasick build caps with final r14CaseSensitive setting
    if !cfg.r14_forbidden_literals.is_empty() {
        AhoCorasick::build(&cfg.r14_forbidden_literals, !cfg.r14_case_sensitive).map_err(
            |msg| {
                AppError::new(
                    "invalid_config_r14",
                    format!("r14ForbiddenLiterals exceeds matcher caps: {msg}"),
                )
            },
        )?;
    }

    Ok(LoadedConfig {
        config: cfg,
        warnings,
    })
}

fn parse_budgets(node: &JsonNode, budgets: &mut BudgetsConfig) -> Result<(), AppError> {
    let map = node
        .as_object()
        .ok_or_else(|| AppError::new("invalid_config_type", "budgets must be a JSON object."))?;
    for (k, v) in map {
        let num = v.as_u64().ok_or_else(|| {
            AppError::new(
                "invalid_config_type",
                format!(
                    "Budget value at line {} must be a non-negative integer.",
                    v.range.start_line
                ),
            )
        })?;
        match k.as_str() {
            "maxActiveBytes" => {
                if num == 0 {
                    return Err(AppError::new(
                        "invalid_config_range",
                        "budgets.maxActiveBytes must be > 0.",
                    ));
                }
                budgets.max_active_bytes = num;
            }
            "maxSkillFmBytes" => budgets.max_skill_fm_bytes = num,
            "maxSkillBodyPreloadBytes" => budgets.max_skill_body_preload_bytes = num,
            "maxSkillBodyHardBytes" => budgets.max_skill_body_hard_bytes = num,
            "maxSkillBodyHardLines" => budgets.max_skill_body_hard_lines = num as usize,
            "maxActiveMcpServers" => budgets.max_active_mcp_servers = num,
            "maxMcpEstTokens" => budgets.max_mcp_est_tokens = num,
            "r13WarnBullets" => budgets.r13_warn_bullets = num as usize,
            "r13InfoBullets" => budgets.r13_info_bullets = num as usize,
            _ => {
                return Err(AppError::new(
                    "unknown_config_key",
                    format!(
                        "Unknown key under 'budgets' at line {} in acg.config.json.",
                        v.range.start_line
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn canonical_rule_id(raw: &str) -> Option<&'static str> {
    KNOWN_RULE_IDS
        .iter()
        .copied()
        .find(|id| id.eq_ignore_ascii_case(raw))
}

fn parse_rules_section(node: &JsonNode, cfg: &mut AcgConfig) -> Result<(), AppError> {
    let map = node
        .as_object()
        .ok_or_else(|| AppError::new("invalid_config_type", "rules must be a JSON object."))?;
    for (k, v) in map {
        match k.as_str() {
            "disabled" => {
                let list = parse_string_list(v, "rules.disabled")?;
                for rule_id in list {
                    if is_r09_rule(&rule_id) {
                        return Err(AppError::new(
                            "invalid_config_r09_disabled",
                            "R09 rules cannot be disabled in acg.config.json.",
                        ));
                    }
                    let Some(canon) = canonical_rule_id(&rule_id) else {
                        return Err(AppError::new(
                            "invalid_config_value",
                            "Unknown rule ID in rules.disabled.",
                        ));
                    };
                    cfg.disabled_rules.insert(canon.to_string());
                }
            }
            "severityOverrides" => {
                let ov_map = v.as_object().ok_or_else(|| {
                    AppError::new(
                        "invalid_config_type",
                        "rules.severityOverrides must be a JSON object.",
                    )
                })?;
                for (rule_id, sev_node) in ov_map {
                    let sev_str = sev_node.as_str().ok_or_else(|| {
                        AppError::new(
                            "invalid_config_type",
                            "rules.severityOverrides values must be strings ('error'|'warn'|'info').",
                        )
                    })?;
                    let sev = Severity::parse(sev_str).ok_or_else(|| {
                        AppError::new(
                            "invalid_config_value",
                            format!(
                                "Invalid severity override at line {}; expected 'error', 'warn', or 'info'.",
                                sev_node.range.start_line
                            ),
                        )
                    })?;
                    let Some(canon) = canonical_rule_id(rule_id) else {
                        return Err(AppError::new(
                            "invalid_config_value",
                            format!(
                                "Unknown rule ID in rules.severityOverrides at line {}.",
                                sev_node.range.start_line
                            ),
                        ));
                    };
                    if is_r09_rule(canon) {
                        let floor = r09_severity_floor(canon);
                        if sev.rank() < floor.rank() {
                            return Err(AppError::new(
                                "invalid_config_r09_downgraded",
                                "R09 rules cannot have their severity lowered in acg.config.json.",
                            ));
                        }
                    }
                    cfg.severity_overrides.insert(canon.to_string(), sev);
                }
            }
            _ => {
                return Err(AppError::new(
                    "unknown_config_key",
                    format!(
                        "Unknown key under 'rules' at line {} in acg.config.json.",
                        v.range.start_line
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn parse_string_list(node: &JsonNode, field: &str) -> Result<Vec<String>, AppError> {
    let arr = node.as_array().ok_or_else(|| {
        AppError::new(
            "invalid_config_type",
            format!("{field} must be an array of strings."),
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            AppError::new(
                "invalid_config_type",
                format!("{field} elements must be strings."),
            )
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

pub fn is_r09_rule(rule_id: &str) -> bool {
    let up = rule_id.to_ascii_uppercase();
    up == "R09" || up.starts_with("R09")
}

pub(crate) fn r09_severity_floor(rule_id: &str) -> Severity {
    match rule_id.to_ascii_uppercase().as_str() {
        "R09D" => Severity::Warn,
        _ => Severity::Error,
    }
}
