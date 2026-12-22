pub mod budget;
pub(crate) mod cache;
pub mod catalog;
pub mod collision;
pub mod duplication;
pub mod frontmatter;
pub mod gating;
pub mod hygiene;
pub mod mcp;
pub mod references;
pub mod security;
pub(crate) mod shell_spec;

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{is_r09_rule, r09_severity_floor, AcgConfig};
use crate::model::{
    Budget, Category, ContextIr, Finding, Layer, Range, Runtime, SavingsScope, Scope, Severity,
    SkipCode, SkipEntry,
};
use cache::RuleParseCache;

#[derive(Debug, Clone)]
pub struct RuleRunOptions {
    pub scan_examples: bool,
    pub no_path_probe: bool,
    pub strict_path: bool,
    pub no_mcp: bool,
}

#[derive(Debug, Clone)]
pub struct RuleRunOutput {
    pub findings: Vec<Finding>,
    pub skips: Vec<SkipEntry>,
    pub suppressed_count: u64,
    pub completeness_forced_incomplete: bool,
    pub est_total_save_bytes: u64,
    pub est_on_demand_save_bytes: u64,
    pub mcp_static_est_token_range: [u64; 2],
    pub mcp_active_count: Option<u64>,
    pub detected_r09b_literals: Vec<String>,
}

type FileSuppressionMap<'a> = BTreeMap<(Layer, &'a str), Vec<(usize, usize, BTreeSet<String>)>>;

/// FNV-1a 64-bit hex fingerprint over strictly non-secret semantic inputs.
pub fn make_fingerprint(
    rule_id: &str,
    layer: Layer,
    file: Option<&str>,
    semantic_anchor: &str,
    ordinal: usize,
) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let prime: u64 = 0x0000_0100_0000_01b3;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= b as u64;
            hash = hash.wrapping_mul(prime);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(prime);
    };
    feed(rule_id.as_bytes());
    feed(layer.as_str().as_bytes());
    feed(file.unwrap_or("").as_bytes());
    feed(semantic_anchor.as_bytes());
    feed(ordinal.to_string().as_bytes());
    format!("{hash:016x}")
}

/// Non-secret FNV-1a 64-bit hex digest for stabilizing per-target fingerprint anchors
/// without placing raw paths or secret-adjacent strings into anchor labels.
pub(crate) fn hash_anchor(s: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let prime: u64 = 0x0000_0100_0000_01b3;
    for &b in s.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(prime);
    }
    format!("{hash:016x}")
}

#[doc(hidden)]
pub fn run_m1a_rules(
    ir: &ContextIr,
    budget: &Budget,
    cfg: &AcgConfig,
    config_warnings: &[Finding],
    opts: &RuleRunOptions,
) -> RuleRunOutput {
    run_rules_scoped(ir, budget, cfg, config_warnings, opts, Scope::Effective)
}

pub(crate) fn run_rules_scoped(
    ir: &ContextIr,
    budget: &Budget,
    cfg: &AcgConfig,
    config_warnings: &[Finding],
    opts: &RuleRunOptions,
    scope: Scope,
) -> RuleRunOutput {
    run_rules_scoped_with_shared(ir, budget, cfg, config_warnings, opts, scope, None)
}

pub(crate) fn run_rules_scoped_with_shared(
    ir: &ContextIr,
    budget: &Budget,
    cfg: &AcgConfig,
    config_warnings: &[Finding],
    opts: &RuleRunOptions,
    scope: Scope,
    shared_security: Option<&crate::engine::SharedProjectSecurity>,
) -> RuleRunOutput {
    let mut findings: Vec<Finding> = Vec::new();
    let mut skips: Vec<SkipEntry> = Vec::new();
    let mut forced_incomplete = false;
    let mut cache = RuleParseCache::new(ir);

    // Include any config-load warnings (e.g., untrusted in-tree r09AllowlistedFiles ignored)
    for (idx, w) in config_warnings.iter().enumerate() {
        let mut cloned = w.clone();
        if cloned.fingerprint.is_empty() {
            cloned.fingerprint = make_fingerprint(
                &cloned.rule_id,
                cloned.layer,
                cloned.file.as_deref(),
                "untrusted_r09_config_ignored",
                idx,
            );
        }
        findings.push(cloned);
    }

    // Core rules
    // Antigravity 20k-token aggregate rules demotion forces incomplete completeness even if R01 is disabled.
    if ir.runtime == Runtime::Antigravity && budget::antigravity_rules_exceed_demotion_proxy(ir) {
        forced_incomplete = true;
    }
    if !is_disabled(cfg, "R01") && budget::run_r01(ir, budget, cfg, &mut findings) {
        forced_incomplete = true;
    }
    if !is_disabled(cfg, "R02") {
        duplication::run_r02(ir, &mut cache, &mut findings);
    }
    if !is_disabled(cfg, "R03") {
        collision::run_r03(ir, &mut findings);
    }
    let (mcp_est_range, mcp_active_count) = if opts.no_mcp {
        ([0, 0], Some(0))
    } else if !is_disabled(cfg, "R04") {
        let res = mcp::run_r04(ir, cfg, opts.no_path_probe, opts.strict_path, &mut findings);
        (res.est_token_range, Some(res.active_count))
    } else {
        // Keep MCP budget counting + cross-layer shadowing deduplication accurate even when R04 is disabled.
        let res = mcp::analyze_mcp_budget_only(ir, cfg);
        (res.est_token_range, Some(res.active_count))
    };
    if !is_disabled(cfg, "R05") {
        references::run_r05(ir, &mut cache, &mut findings);
    }
    if !is_disabled(cfg, "R06") {
        gating::run_r06(ir, cfg, &mut findings);
    }
    if !is_disabled(cfg, "R07") {
        security::run_r07(ir, cfg, &mut cache, &mut findings, &mut skips);
    }
    if !is_disabled(cfg, "R08") {
        frontmatter::run_r08(ir, cfg, &mut findings, &mut skips);
    }
    if !is_disabled(cfg, "R10") {
        references::run_r10_local(ir, &mut findings);
    }
    if !is_disabled(cfg, "R11") {
        references::run_r11(ir, &mut cache, &mut findings);
    }
    if !is_disabled(cfg, "R12a") && !is_disabled(cfg, "R12") {
        budget::run_r12a(ir, &mut findings);
    }
    if !is_disabled(cfg, "R12b") && !is_disabled(cfg, "R12") {
        budget::run_r12b(ir, &mut findings);
    }
    if !is_disabled(cfg, "R12c") && !is_disabled(cfg, "R12") {
        budget::run_r12c(ir, cfg, &mut findings);
    }
    if !is_disabled(cfg, "R13a") && !is_disabled(cfg, "R13") {
        hygiene::run_r13a(ir, cfg, &mut cache, &mut findings);
    }
    if !is_disabled(cfg, "R13b") && !is_disabled(cfg, "R13") {
        hygiene::run_r13b_scoped(ir, scope, opts.no_path_probe, &mut findings, &mut skips);
    }
    if !is_disabled(cfg, "R13") {
        for (idx, sk) in ir
            .skips
            .iter()
            .filter(|s| s.code == SkipCode::MixedOpencodeV1V2Schema)
            .enumerate()
        {
            let layer = sk
                .file
                .as_deref()
                .map(|f| {
                    if f.starts_with("user/") {
                        Layer::User
                    } else {
                        Layer::Project
                    }
                })
                .unwrap_or(Layer::Project);
            findings.push(Finding {
                rule_id: "R13".to_string(),
                fingerprint: make_fingerprint(
                    "R13",
                    layer,
                    sk.file.as_deref(),
                    "mixed_opencode_v1_v2_schema",
                    idx,
                ),
                severity: Severity::Warn,
                category: Category::Hygiene,
                layer,
                file: sk.file.clone(),
                range: Some(Range {
                    start_line: 1,
                    end_line: 1,
                    start_col: 1,
                    end_col: 2,
                }),
                related_locations: Vec::new(),
                matched_bytes: 0,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: "OpenCode configuration mixes V1 and V2 schema fields in the same file."
                    .to_string(),
                suggestion:
                    "Migrate opencode.json to a single schema version (either V1 or V2) to avoid ambiguous permissions/MCP behavior."
                        .to_string(),
                suppressed: false,
                byte_span: None,
            });
        }
    }
    if !is_disabled(cfg, "R14") {
        security::run_r14(ir, cfg, &mut cache, &mut findings, &mut skips);
    }

    // R09 ALWAYS runs across the union of all supported runtimes (cannot be disabled)
    let mut detected_r09b_literals: Vec<String> = Vec::new();
    if let Some(shared) = shared_security {
        findings.extend(shared.r09_findings.iter().cloned());
        skips.extend(shared.r09_skips.iter().cloned());
        detected_r09b_literals.extend(shared.detected_r09b_literals.iter().cloned());
        security::run_r09d_on_extra_files(
            ir,
            &shared.r09d_covered_paths,
            &mut cache,
            &mut findings,
            &mut skips,
        );
    } else {
        security::run_r09(
            ir,
            opts,
            &mut cache,
            &mut findings,
            &mut skips,
            &mut detected_r09b_literals,
        );
    }

    // Collect inline suppression spans + forbidden R09 inline-ignore attempts + unclosed blocks
    // Keyed by unique `(layer, rel_path)` so User and Project files with identical basenames never collide.
    let mut file_suppressions: FileSuppressionMap = BTreeMap::new();
    for f in &ir.security_union_files {
        let low = f.rel_path.to_ascii_lowercase();
        let is_md_or_txt = low.ends_with(".md") || low.ends_with(".mdc") || low.ends_with(".txt");
        if !is_md_or_txt {
            continue;
        }
        let is_md = low.ends_with(".md") || low.ends_with(".mdc");
        if !is_md && !f.content.contains("acg-ignore") {
            continue;
        }
        let md = cache.markdown(f);
        for (idx, (line, col)) in md.r09_suppression_attempts.iter().enumerate() {
            findings.push(Finding {
                rule_id: "R09".to_string(),
                fingerprint: make_fingerprint(
                    "R09",
                    f.layer,
                    Some(&f.rel_path),
                    "r09_inline_suppression_forbidden",
                    idx,
                ),
                severity: Severity::Warn,
                category: Category::Security,
                layer: f.layer,
                file: Some(f.rel_path.clone()),
                range: Some(Range {
                    start_line: *line,
                    end_line: *line,
                    start_col: *col,
                    end_col: col + 15,
                }),
                related_locations: Vec::new(),
                matched_bytes: 0,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: "Inline acg-ignore directive attempted to suppress R09 (r09_inline_suppression_forbidden); ignored.".to_string(),
                suggestion: "Remove inline R09 suppression; use an explicit out-of-band --config allowlist only for verified synthetic fixtures.".to_string(),
                suppressed: false,
                byte_span: None,
            });
        }
        if !is_disabled(cfg, "R13") {
            for (idx, start_line) in md.unclosed_ignore_blocks.iter().enumerate() {
                findings.push(Finding {
                    rule_id: "R13".to_string(),
                    fingerprint: make_fingerprint(
                        "R13",
                        f.layer,
                        Some(&f.rel_path),
                        "unclosed_acg_ignore_start",
                        idx,
                    ),
                    severity: Severity::Info,
                    category: Category::Hygiene,
                    layer: f.layer,
                    file: Some(f.rel_path.clone()),
                    range: Some(Range {
                        start_line: *start_line,
                        end_line: *start_line,
                        start_col: 1,
                        end_col: 2,
                    }),
                    related_locations: Vec::new(),
                    matched_bytes: 0,
                    est_save_bytes: 0,
                    savings_scope: SavingsScope::None,
                    message: "Unclosed <!-- acg-ignore-start --> directive extends to end of file."
                        .to_string(),
                    suggestion:
                        "Add a matching <!-- acg-ignore-end --> comment to bound the suppression span."
                            .to_string(),
                    suppressed: false,
                    byte_span: None,
                });
            }
        }
        if !md.suppressions.is_empty() {
            let entry = file_suppressions
                .entry((f.layer, f.rel_path.as_str()))
                .or_default();
            for sp in &md.suppressions {
                let set: BTreeSet<String> = sp.rules.iter().cloned().collect();
                entry.push((sp.start_line, sp.end_line, set));
            }
        }
    }

    // Apply severity overrides (non-R09 or R09 escalations only; defense-in-depth sub-rule floor check)
    for finding in &mut findings {
        if let Some(ov) = cfg
            .severity_overrides
            .get(&finding.rule_id)
            .copied()
            .or_else(|| parent_rule_override(cfg, &finding.rule_id))
        {
            if is_r09_rule(&finding.rule_id) {
                let floor = if finding.rule_id == "R09" {
                    Severity::Warn
                } else {
                    r09_severity_floor(&finding.rule_id)
                };
                if ov.rank() >= floor.rank() {
                    finding.severity = ov;
                }
            } else {
                finding.severity = ov;
            }
        }
    }

    // Apply suppressions: inline for non-R09; trusted out-of-band allowlist for R09*
    let mut suppressed_count: u64 = 0;
    for finding in &mut findings {
        if is_r09_rule(&finding.rule_id) {
            // Never suppress the policy warning about untrusted/inline R09 attempts themselves
            let is_policy_warn = finding.rule_id == "R09";
            if !is_policy_warn {
                if let Some(ref fpath) = finding.file {
                    let allowlisted = cfg.r09_allowlisted_files.contains(fpath)
                        || fpath.strip_prefix("user/").is_some_and(|stripped| {
                            finding.layer == Layer::User
                                && cfg.r09_allowlisted_files.contains(stripped)
                        });
                    if allowlisted {
                        finding.suppressed = true;
                        suppressed_count += 1;
                    }
                }
            }
            continue;
        }

        if let (Some(ref fpath), Some(range)) = (&finding.file, finding.range) {
            if let Some(spans) = file_suppressions.get(&(finding.layer, fpath.as_str())) {
                let matched = spans.iter().any(|(s, e, rules)| {
                    range.start_line >= *s
                        && range.start_line <= *e
                        && (rules.contains(&finding.rule_id)
                            || rules.contains(rule_family(&finding.rule_id)))
                });
                if matched {
                    finding.suppressed = true;
                    suppressed_count += 1;
                }
            }
        }
    }

    // Deterministic sort
    findings.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.layer.cmp(&b.layer))
            .then_with(|| {
                a.file
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.file.as_deref().unwrap_or(""))
            })
            .then_with(|| {
                a.range
                    .map(|r| r.start_line)
                    .unwrap_or(0)
                    .cmp(&b.range.map(|r| r.start_line).unwrap_or(0))
            })
            .then_with(|| {
                a.range
                    .map(|r| r.start_col)
                    .unwrap_or(0)
                    .cmp(&b.range.map(|r| r.start_col).unwrap_or(0))
            })
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });

    let (est_total_save_bytes, est_on_demand_save_bytes) =
        compute_dedup_savings(&findings, budget.modeled_prefix_bytes);

    RuleRunOutput {
        findings,
        skips,
        suppressed_count,
        completeness_forced_incomplete: forced_incomplete,
        est_total_save_bytes,
        est_on_demand_save_bytes,
        mcp_static_est_token_range: mcp_est_range,
        mcp_active_count,
        detected_r09b_literals,
    }
}

fn is_disabled(cfg: &AcgConfig, rule_id: &str) -> bool {
    !is_r09_rule(rule_id)
        && (cfg.disabled_rules.contains(rule_id)
            || cfg.disabled_rules.contains(rule_family(rule_id)))
}

fn parent_rule_override(cfg: &AcgConfig, rule_id: &str) -> Option<Severity> {
    let fam = rule_family(rule_id);
    if fam != rule_id {
        cfg.severity_overrides.get(fam).copied()
    } else {
        None
    }
}

fn rule_family(rule_id: &str) -> &str {
    if rule_id.len() >= 3 && rule_id.starts_with('R') {
        &rule_id[..3]
    } else {
        rule_id
    }
}

fn rule_priority(rule_id: &str) -> u8 {
    match rule_family(rule_id) {
        "R09" => 7,
        "R08" => 6,
        "R05" => 5,
        "R02" => 4,
        "R06" => 3,
        "R03" => 2,
        "R01" => 1,
        _ => 0,
    }
}

/// Byte-range deduplicated savings partitioned strictly into prefix vs on-demand.
pub fn compute_dedup_savings(findings: &[Finding], modeled_prefix_bytes: u64) -> (u64, u64) {
    let prefix = dedup_scope_savings(findings, SavingsScope::Prefix).min(modeled_prefix_bytes);
    let on_demand = dedup_scope_savings(findings, SavingsScope::OnDemand);
    (prefix, on_demand)
}

fn dedup_scope_savings(findings: &[Finding], scope: SavingsScope) -> u64 {
    let mut active: Vec<&Finding> = findings
        .iter()
        .filter(|f| !f.suppressed && f.savings_scope == scope && f.est_save_bytes > 0)
        .collect();
    active.sort_by_key(|a| std::cmp::Reverse(rule_priority(&a.rule_id)));

    let mut covered_by_file: BTreeMap<(Layer, &str), BTreeMap<usize, usize>> = BTreeMap::new();
    let mut credited_by_file: BTreeMap<(Layer, &str), u64> = BTreeMap::new();
    let mut total: u64 = 0;
    let mut max_aggregate: u64 = 0;

    for f in active {
        match (&f.file, f.byte_span) {
            (Some(file), Some(span)) if span.end > span.start => {
                let key = (f.layer, file.as_str());
                let intervals = covered_by_file.entry(key).or_default();
                let uncovered = credit_span(intervals, span.start, span.end);
                let orig_len = (span.end - span.start) as u64;
                if uncovered > 0 {
                    let credit = f.est_save_bytes.saturating_mul(uncovered) / orig_len;
                    total = total.saturating_add(credit);
                    let entry = credited_by_file.entry(key).or_insert(0);
                    *entry = entry.saturating_add(credit);
                }
            }
            (Some(file), _) => {
                // File-scoped spanless finding (e.g. R06, R11, R12a/b/c, R03): deduplicate per (layer, file)
                // so findings on distinct files sum while overlapping findings on the same file do not double-count.
                let key = (f.layer, file.as_str());
                let already = credited_by_file.get(&key).copied().unwrap_or(0);
                if f.est_save_bytes > already {
                    let delta = f.est_save_bytes - already;
                    total = total.saturating_add(delta);
                    credited_by_file.insert(key, f.est_save_bytes);
                }
            }
            (None, _) => {
                // Workspace-level aggregate finding (e.g. R01 overage): take max against summed finer credits.
                max_aggregate = max_aggregate.max(f.est_save_bytes);
            }
        }
    }
    total.max(max_aggregate)
}

/// Maintain disjoint half-open spans in priority order. Only a predecessor and
/// intervals absorbed by this insert can overlap, so total work is O(n log n).
fn credit_span(covered: &mut BTreeMap<usize, usize>, start: usize, end: usize) -> u64 {
    let left = match covered.range(..=start).next_back() {
        Some((_, &right)) if right >= end => return 0,
        Some((&left, &right)) if right >= start => left,
        _ => start,
    };
    let mut right = end;
    let mut previous = 0;
    while let Some((&a, &b)) = covered.range(left..=end).next() {
        previous += b - a;
        right = right.max(b);
        covered.remove(&a);
    }
    covered.insert(left, right);
    (right - left - previous) as u64
}

#[test]
fn savings_match_byte_coverage_for_overlapping_and_out_of_order_spans() {
    let mut ranges = BTreeMap::new();
    let mut bytes = BTreeSet::new();
    for i in 0..240 {
        let start = (i * 97) % 401;
        let end = start + 1 + (i * 7) % 19;
        let fresh = (start..end).filter(|&n| bytes.insert(n)).count();
        assert_eq!(credit_span(&mut ranges, start, end), fresh as u64);
    }
}
