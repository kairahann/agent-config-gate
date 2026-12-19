use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::adapter::{load_context_ir, AdapterRequest};
use crate::config::AcgConfig;
use crate::fs_safe;
use crate::model::{
    AppError, Budget, CompareReport, Completeness, Finding, FrontmatterState, ScanReport,
    Scenarios, Severity,
};
use crate::parse::json::{parse_json, JsonMode, JsonNode};
use crate::report::redact_report_with_literals;
use crate::rules::{run_m1a_rules, RuleRunOptions};

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandMode {
    Scan,
    Check,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    Error,
    Warn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipPolicy {
    Ignore,
    Warn,
    Fail,
}

#[derive(Debug, Clone)]
pub struct EngineOptions {
    pub mode: CommandMode,
    pub adapter: AdapterRequest,
    pub fail_on: FailOn,
    pub skip_policy: SkipPolicy,
    pub allow_empty: bool,
    pub scan_examples: bool,
    pub no_path_probe: bool,
    pub strict_path: bool,
    pub turns_per_day: u64,
    pub window_tokens: u64,
    pub compare_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct EngineOutcome {
    pub report: ScanReport,
    pub exit_code: i32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct EnginePhaseTimings {
    pub ir_load_ms: f64,
    pub rules_budget_redact_ms: f64,
    pub total_ms: f64,
}

pub fn run_engine(
    opts: &EngineOptions,
    cfg: &AcgConfig,
    config_warnings: &[Finding],
) -> Result<EngineOutcome, AppError> {
    let (outcome, _, _) = run_engine_inner(opts, cfg, config_warnings)?;
    Ok(outcome)
}

pub fn run_engine_timed(
    opts: &EngineOptions,
    cfg: &AcgConfig,
    config_warnings: &[Finding],
) -> Result<(EngineOutcome, EnginePhaseTimings), AppError> {
    let (outcome, timings, _) = run_engine_inner(opts, cfg, config_warnings)?;
    Ok((outcome, timings))
}

pub(crate) fn run_engine_with_protected_paths(
    opts: &EngineOptions,
    cfg: &AcgConfig,
    config_warnings: &[Finding],
) -> Result<(EngineOutcome, Vec<PathBuf>), AppError> {
    let (outcome, _, protected_paths) = run_engine_inner(opts, cfg, config_warnings)?;
    Ok((outcome, protected_paths))
}

fn run_engine_inner(
    opts: &EngineOptions,
    cfg: &AcgConfig,
    config_warnings: &[Finding],
) -> Result<(EngineOutcome, EnginePhaseTimings, Vec<PathBuf>), AppError> {
    let t_total = std::time::Instant::now();
    // Validate and load --compare baseline BEFORE running scan/save (Rev 8 §6.2)
    let baseline = match &opts.compare_path {
        Some(p) => Some(load_compare_baseline(p)?),
        None => None,
    };

    let t_ir = std::time::Instant::now();
    let ir = load_context_ir(&opts.adapter, cfg);
    let ir_load_ms = t_ir.elapsed().as_secs_f64() * 1000.0;

    let mut protected_set: BTreeSet<PathBuf> = BTreeSet::new();
    for r in &ir.rules {
        protected_set.insert(r.file.abs_path.clone());
    }
    for s in &ir.skills {
        protected_set.insert(s.file.abs_path.clone());
    }
    for f in &ir.other_files {
        protected_set.insert(f.abs_path.clone());
    }
    for f in &ir.included_files {
        protected_set.insert(f.abs_path.clone());
    }
    for f in &ir.security_union_files {
        protected_set.insert(f.abs_path.clone());
    }
    let protected_paths: Vec<PathBuf> = protected_set.into_iter().collect();

    let t_rules = std::time::Instant::now();

    // Compute modeled budget
    let mut budget = Budget {
        agent_modeled_bytes: ir.agent_modeled_bytes,
        mcp_configured_active_count: ir.mcp_configured_active_count,
        mcp_deferred_by_default: ir.mcp_deferred_by_default,
        mcp_static_est_token_range: ir.mcp_static_est_token_range,
        ..Budget::default()
    };

    for rule in &ir.rules {
        budget.raw_file_bytes = budget
            .raw_file_bytes
            .saturating_add(rule.file.raw_bytes_len);
        if let FrontmatterState::Parsed(fm) = &rule.frontmatter {
            budget.normalized_fm_bytes = budget
                .normalized_fm_bytes
                .saturating_add(fm.raw_normalized_bytes);
        }
        if rule.is_always_on {
            budget.rule_bytes = budget.rule_bytes.saturating_add(rule.modeled_bytes);
            budget.import_bytes = budget
                .import_bytes
                .saturating_add(rule.import_normalized_bytes);
        } else {
            budget.on_demand_body_bytes = budget
                .on_demand_body_bytes
                .saturating_add(rule.modeled_bytes);
        }
    }

    for skill in &ir.skills {
        budget.raw_file_bytes = budget
            .raw_file_bytes
            .saturating_add(skill.file.raw_bytes_len);
        if let FrontmatterState::Parsed(fm) = &skill.frontmatter {
            budget.normalized_fm_bytes = budget
                .normalized_fm_bytes
                .saturating_add(fm.raw_normalized_bytes);
        }
        if skill.advertised {
            budget.active_skill_modeled_bytes = budget
                .active_skill_modeled_bytes
                .saturating_add(skill.modeled_startup_bytes);
        }
        budget.on_demand_body_bytes = budget
            .on_demand_body_bytes
            .saturating_add(skill.on_demand_body_bytes);
    }

    budget.modeled_prefix_bytes = budget
        .rule_bytes
        .saturating_add(budget.import_bytes)
        .saturating_add(budget.active_skill_modeled_bytes)
        .saturating_add(budget.agent_modeled_bytes);

    let rule_out = run_m1a_rules(
        &ir,
        &budget,
        cfg,
        config_warnings,
        &RuleRunOptions {
            scan_examples: opts.scan_examples,
            no_path_probe: opts.no_path_probe,
            strict_path: opts.strict_path,
            no_mcp: opts.adapter.no_mcp,
        },
    );

    budget.est_total_save_bytes = rule_out.est_total_save_bytes;
    budget.est_on_demand_save_bytes = rule_out.est_on_demand_save_bytes;
    budget.mcp_static_est_token_range = rule_out.mcp_static_est_token_range;
    if let Some(cnt) = rule_out.mcp_active_count {
        budget.mcp_configured_active_count = cnt;
    }

    let mut all_skips = ir.skips;
    all_skips.extend(rule_out.skips);
    all_skips.sort_by(|a, b| {
        a.code
            .cmp(&b.code)
            .then_with(|| {
                a.file
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.file.as_deref().unwrap_or(""))
            })
            .then_with(|| a.reason.cmp(&b.reason))
    });
    all_skips.dedup_by(|a, b| a.code == b.code && a.file == b.file && a.reason == b.reason);

    let completeness =
        if !all_skips.is_empty() || ir.forced_incomplete || rule_out.completeness_forced_incomplete
        {
            Completeness::Incomplete
        } else {
            Completeness::Complete
        };

    let cold_tokens = budget.modeled_prefix_bytes / 4;
    let window_percent = if opts.window_tokens == 0 {
        0.0
    } else {
        (cold_tokens as f64 / opts.window_tokens as f64) * 100.0
    };

    let compare = baseline.map(|base| {
        let cur_fps: BTreeSet<&str> = rule_out
            .findings
            .iter()
            .filter(|f| !f.suppressed)
            .map(|f| f.fingerprint.as_str())
            .collect();
        let base_fps: BTreeSet<&str> = base.fingerprints.iter().map(String::as_str).collect();
        let added = cur_fps.difference(&base_fps).count() as u64;
        let removed = base_fps.difference(&cur_fps).count() as u64;
        let persisted = cur_fps.intersection(&base_fps).count() as u64;
        let bytes_delta = clamp_i128_to_i64(
            (budget.modeled_prefix_bytes as i128) - (base.modeled_prefix_bytes as i128),
        );
        let tok_delta_i128 =
            ((budget.modeled_prefix_bytes / 4) as i128) - ((base.modeled_prefix_bytes / 4) as i128);
        let daily_delta =
            clamp_i128_to_i64(tok_delta_i128.saturating_mul(opts.turns_per_day as i128));
        CompareReport {
            baseline_file: base.display_name,
            baseline_schema_version: base.schema_version,
            modeled_prefix_bytes_delta: bytes_delta,
            findings_added: added,
            findings_removed: removed,
            findings_persisted: persisted,
            daily_proxy_tokens_delta: daily_delta,
        }
    });

    let mut report = ScanReport {
        schema_version: "1.0".to_string(),
        tool_version: TOOL_VERSION.to_string(),
        runtime: ir.runtime,
        runtime_profile: ir.runtime_profile,
        path_base: ir.path_base,
        completeness,
        unmeasured_sources: ir.unmeasured_sources,
        skips: all_skips,
        suppressed_count: rule_out.suppressed_count,
        budget,
        scenarios: Scenarios {
            proxy_tokenizer: "bytes/4".to_string(),
            cold_proxy_tokens_per_turn: cold_tokens,
            window_tokens_scenario: opts.window_tokens,
            window_percent_scenario: window_percent,
        },
        findings: rule_out.findings,
        compare,
        truncation: None,
    };
    // Decide from the complete set, before selecting diagnostic details for display.
    let exit_code = match opts.mode {
        CommandMode::Scan => 0,
        CommandMode::Check => evaluate_check_exit(
            &report,
            ir.total_discovered_candidates,
            ir.security_union_files.len(),
            opts.fail_on,
            opts.skip_policy,
            opts.allow_empty,
        )?,
    };

    crate::report::limits::bound_details(&mut report);
    redact_report_with_literals(&mut report, &rule_out.detected_r09b_literals);
    let rules_budget_redact_ms = t_rules.elapsed().as_secs_f64() * 1000.0;
    let timings = EnginePhaseTimings {
        ir_load_ms,
        rules_budget_redact_ms,
        total_ms: t_total.elapsed().as_secs_f64() * 1000.0,
    };
    Ok((
        EngineOutcome { report, exit_code },
        timings,
        protected_paths,
    ))
}

#[inline]
fn clamp_i128_to_i64(v: i128) -> i64 {
    v.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

fn evaluate_check_exit(
    report: &ScanReport,
    total_candidates: usize,
    loaded_files: usize,
    fail_on: FailOn,
    skip_policy: SkipPolicy,
    allow_empty: bool,
) -> Result<i32, AppError> {
    // 100% skipped check -> exit 2 unless --allow-empty
    if total_candidates > 0 && loaded_files == 0 && !report.skips.is_empty() && !allow_empty {
        return Err(AppError::new(
            "all_inputs_skipped",
            "100% of discovered configuration files were skipped; pass --allow-empty to override.",
        ));
    }

    // P0-2: ANY securityRelevant skip on an in-scope artifact fails closed with exit 1!
    if report.skips.iter().any(|s| s.security_relevant) {
        return Ok(1);
    }

    // Active findings meeting --fail-on threshold
    let finding_fail = report.findings.iter().any(|f| {
        !f.suppressed
            && match fail_on {
                FailOn::Error => f.severity == Severity::Error,
                FailOn::Warn => matches!(f.severity, Severity::Error | Severity::Warn),
            }
    });
    if finding_fail {
        return Ok(1);
    }

    if skip_policy == SkipPolicy::Fail && !report.skips.is_empty() {
        return Ok(1);
    }

    Ok(0)
}

struct CompareBaseline {
    display_name: String,
    schema_version: String,
    modeled_prefix_bytes: u64,
    fingerprints: Vec<String>,
}

fn load_compare_baseline(path: &Path) -> Result<CompareBaseline, AppError> {
    let raw = fs_safe::read_bounded_utf8_no_symlink(
        path,
        "compare_read_failed",
        "--compare baseline snapshot",
    )?;
    let stripped = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let root = parse_json(stripped, JsonMode::Strict).map_err(|e| {
        AppError::new(
            "compare_invalid_json",
            format!(
                "Malformed --compare JSON at {}:{}: {}",
                e.line, e.col, e.message
            ),
        )
    })?;
    let obj = root.as_object().ok_or_else(|| {
        AppError::new(
            "compare_invalid_schema",
            "--compare snapshot root must be a JSON object.",
        )
    })?;
    if obj.contains_key("reportTruncated") {
        return Err(AppError::new(
            "compare_truncated",
            "Cannot compare against a truncated snapshot; use a complete baseline.",
        ));
    }
    let schema_ver = obj
        .get("schemaVersion")
        .and_then(JsonNode::as_str)
        .ok_or_else(|| {
            AppError::new(
                "compare_missing_version",
                "--compare snapshot is missing schemaVersion.",
            )
        })?;
    let Some((major, minor)) = schema_ver.split_once('.') else {
        return Err(AppError::new(
            "compare_incompatible_schema",
            "Invalid --compare schemaVersion format; expected '1.<minor>'.",
        ));
    };
    if major != "1"
        || minor.is_empty()
        || minor.len() > 8
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(AppError::new(
            "compare_incompatible_schema",
            "Incompatible --compare schemaVersion; expected 1.<minor>.",
        ));
    }
    let modeled_prefix_bytes = obj
        .get("budget")
        .and_then(JsonNode::as_object)
        .and_then(|b| b.get("modeledPrefixBytes"))
        .and_then(JsonNode::as_u64)
        .ok_or_else(|| {
            AppError::new(
                "compare_invalid_schema",
                "--compare snapshot is missing numeric budget.modeledPrefixBytes.",
            )
        })?;
    let findings_arr = obj
        .get("findings")
        .and_then(JsonNode::as_array)
        .ok_or_else(|| {
            AppError::new(
                "compare_invalid_schema",
                "--compare snapshot is missing findings array.",
            )
        })?;

    let mut fingerprints = Vec::new();
    for item in findings_arr {
        if let Some(fm) = item.as_object() {
            let suppressed = fm
                .get("suppressed")
                .and_then(JsonNode::as_bool)
                .unwrap_or(false);
            if !suppressed {
                if let Some(fp) = fm.get("fingerprint").and_then(JsonNode::as_str) {
                    fingerprints.push(fp.to_string());
                }
            }
        }
    }

    let display_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));

    Ok(CompareBaseline {
        display_name,
        schema_version: schema_ver.to_string(),
        modeled_prefix_bytes,
        fingerprints,
    })
}
