use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use crate::adapter::{
    default_user_config_files, default_user_config_root, detect_all_runtimes, AdapterRequest,
};
use crate::config::load_config;
use crate::engine::{
    build_shared_project_security, run_engine_with_policy, CommandMode, EngineOptions, FailOn,
    SkipPolicy, TOOL_VERSION,
};
use crate::fs_safe;
use crate::model::{AppError, Runtime, RuntimeSelect, Scope};
use crate::report::{
    json::{render_error_json, render_json_v1},
    markdown::render_markdown,
    pretty::render_pretty_for_cli,
    redact_string,
    sarif::{render_sarif, render_sarif_multi},
    should_show_logo, should_use_color, ColorChoice, OutputFormat,
};

const KNOWN_RUNTIME_PROFILES: &[&str] = &[
    "antigravity-2026.12",
    "antigravity-2026.12-eager",
    "claude-2026.12",
    "opencode-2026.12",
    "cursor-2026.12",
    "copilot-2026.12",
];

#[derive(Debug, Clone)]
pub struct ParsedCli {
    pub mode: CommandMode,
    pub runtime_select: RuntimeSelect,
    pub runtime_profile: Option<String>,
    pub project: PathBuf,
    pub root: Option<PathBuf>,
    pub scope: Scope,
    pub config: Option<PathBuf>,
    pub format: OutputFormat,
    pub color: ColorChoice,
    pub compact: bool,
    pub save: Option<PathBuf>,
    pub compare: Option<PathBuf>,
    pub no_mcp: bool,
    pub no_path_probe: bool,
    pub strict_path: bool,
    pub scan_examples: bool,
    pub max_active_bytes: Option<u64>,
    pub max_skill_fm_bytes: Option<u64>,
    pub turns_per_day: u64,
    pub window_tokens: u64,
    pub fail_on: FailOn,
    pub skip_policy: SkipPolicy,
    pub allow_empty: bool,
}

#[derive(Debug, Clone)]
pub struct CliExecution {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
struct CliInvocation {
    cli: ParsedCli,
    out_sarif: Option<PathBuf>,
    out_markdown: Option<PathBuf>,
    runtime_detected_all: bool,
    fail_on_new: bool,
    max_prefix_delta_bytes: Option<u64>,
}

pub fn run_with_args(args: &[OsString]) -> CliExecution {
    if let Some(first) = args.first().and_then(|a| a.to_str()) {
        if matches!(first, "--help" | "-h" | "help") {
            return CliExecution {
                exit_code: 0,
                stdout: usage_text().to_string(),
                stderr: String::new(),
            };
        }
        if matches!(first, "--version" | "-V") {
            return CliExecution {
                exit_code: 0,
                stdout: format!("acg {TOOL_VERSION}\n"),
                stderr: String::new(),
            };
        }
        if matches!(first, "scan" | "check")
            && args[1..]
                .iter()
                .take_while(|a| a.to_str() != Some("--"))
                .any(|a| matches!(a.to_str(), Some("--help" | "-h")))
        {
            return CliExecution {
                exit_code: 0,
                stdout: usage_text().to_string(),
                stderr: String::new(),
            };
        }
        if first == "rules" {
            return run_rules_cmd(&args[1..]);
        }
        if first == "explain" {
            return run_explain_cmd(&args[1..]);
        }
    }
    let wants_json_err = args_want_json(args);
    match execute_inner(args) {
        Ok(exec) => exec,
        Err(err) => {
            // Global redaction boundary covers ALL error outputs (JSON and stderr).
            let safe_err = AppError::new(err.code, redact_string(&err.message));
            if wants_json_err {
                CliExecution {
                    exit_code: 2,
                    stdout: render_error_json(&safe_err),
                    stderr: String::new(),
                }
            } else {
                CliExecution {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: format!("ERROR [{}]: {}\n", safe_err.code, safe_err.message),
                }
            }
        }
    }
}

fn execute_inner(args: &[OsString]) -> Result<CliExecution, AppError> {
    let mut inv = parse_invocation(args)?;
    inv.cli.project = fs_safe::normalize_project_root(&inv.cli.project);
    inv.cli.root = inv.cli.root.as_deref().map(fs_safe::normalize_user_root);
    let cli = &inv.cli;
    let mut loaded_cfg = load_config(cli.config.as_deref(), &cli.project)?;
    if let Some(max_b) = cli.max_active_bytes {
        loaded_cfg.config.budgets.max_active_bytes = max_b;
    }
    if let Some(max_fm) = cli.max_skill_fm_bytes {
        loaded_cfg.config.budgets.max_skill_fm_bytes = max_fm;
    }

    if inv.fail_on_new && cli.compare.is_none() {
        return Err(AppError::new(
            "invalid_flag_combination",
            "Flag '--fail-on-new' requires '--compare <BASELINE>'.",
        ));
    }
    if inv.max_prefix_delta_bytes.is_some() && cli.compare.is_none() {
        return Err(AppError::new(
            "invalid_flag_combination",
            "Flag '--max-prefix-delta-bytes' requires '--compare <BASELINE>'.",
        ));
    }
    if inv.runtime_detected_all && cli.runtime_profile.is_some() {
        return Err(AppError::new(
            "invalid_flag_combination",
            "Flag '--runtime-profile' cannot be combined with '--runtime detected'.",
        ));
    }

    let targets: Vec<RuntimeSelect> = if inv.runtime_detected_all {
        detect_all_runtimes(&cli.project)
            .into_iter()
            .map(RuntimeSelect::Explicit)
            .collect()
    } else {
        vec![cli.runtime_select]
    };

    let shared_security =
        if inv.runtime_detected_all && cli.scope == Scope::Project && targets.len() > 1 {
            let shared_adapter = AdapterRequest {
                runtime_select: RuntimeSelect::Auto,
                runtime_profile_override: None,
                project_root: cli.project.clone(),
                user_root_override: cli.root.clone(),
                ancestor_stop_root: None,
                scope: cli.scope,
                no_mcp: cli.no_mcp,
            };
            let shared_rule_opts = crate::rules::RuleRunOptions {
                scan_examples: cli.scan_examples,
                no_path_probe: cli.no_path_probe,
                strict_path: cli.strict_path,
                no_mcp: cli.no_mcp,
            };
            Some(build_shared_project_security(
                &shared_adapter,
                &loaded_cfg.config,
                &shared_rule_opts,
            ))
        } else {
            None
        };

    let mut outcomes = Vec::with_capacity(targets.len());
    let mut scanned_paths: Vec<PathBuf> = Vec::new();
    let mut combined_exit = 0i32;

    for rt_sel in targets {
        let engine_opts = EngineOptions {
            mode: cli.mode,
            adapter: AdapterRequest {
                runtime_select: rt_sel,
                runtime_profile_override: if inv.runtime_detected_all {
                    None
                } else {
                    cli.runtime_profile.clone()
                },
                project_root: cli.project.clone(),
                user_root_override: cli.root.clone(),
                ancestor_stop_root: None,
                scope: cli.scope,
                no_mcp: cli.no_mcp,
            },
            fail_on: cli.fail_on,
            skip_policy: cli.skip_policy,
            allow_empty: cli.allow_empty,
            scan_examples: cli.scan_examples,
            no_path_probe: cli.no_path_probe,
            strict_path: cli.strict_path,
            turns_per_day: cli.turns_per_day,
            window_tokens: cli.window_tokens,
            compare_path: cli.compare.clone(),
        };
        let (outcome, paths) = run_engine_with_policy(
            &engine_opts,
            &loaded_cfg.config,
            &loaded_cfg.warnings,
            inv.fail_on_new,
            inv.max_prefix_delta_bytes,
            shared_security.as_ref(),
        )?;
        if outcome.exit_code > combined_exit {
            combined_exit = outcome.exit_code;
        }
        scanned_paths.extend(paths);
        outcomes.push(outcome);
    }

    let reports: Vec<crate::model::ScanReport> =
        outcomes.iter().map(|o| o.report.clone()).collect();
    let multi_mode = inv.runtime_detected_all && reports.len() > 1;
    let outcome = &outcomes[0];

    let mut requested_outputs: Vec<(OutputFormat, &PathBuf)> = Vec::new();
    if let Some(ref save_path) = cli.save {
        requested_outputs.push((OutputFormat::Json, save_path));
    }
    if let Some(ref sarif_path) = inv.out_sarif {
        requested_outputs.push((OutputFormat::Sarif, sarif_path));
    }
    if let Some(ref md_path) = inv.out_markdown {
        requested_outputs.push((OutputFormat::Markdown, md_path));
    }

    let (protected, validated_outputs) = if requested_outputs.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        let protected = build_protected_save_paths(cli, &scanned_paths);
        let mut seen_targets: BTreeSet<Vec<OsString>> = BTreeSet::new();
        let mut validated: Vec<(OutputFormat, PathBuf)> =
            Vec::with_capacity(requested_outputs.len());
        for (fmt, path) in requested_outputs {
            let resolved = fs_safe::validate_save_target(path, &protected)?;
            let key = fs_safe::normalize_for_containment(&resolved);
            if !seen_targets.insert(key) {
                return Err(AppError::new(
                    "duplicate_output_path",
                    "Refusing to write multiple outputs to the same target path.",
                ));
            }
            validated.push((fmt, resolved));
        }
        (protected, validated)
    };

    let render_for_fmt = |fmt: OutputFormat| -> String {
        match fmt {
            OutputFormat::Json => {
                if multi_mode {
                    let mut buf = String::from("{\n  \"schemaVersion\": \"1.0\",\n  \"mode\": \"detected\",\n  \"runs\": [\n");
                    for (idx, r) in reports.iter().enumerate() {
                        buf.push_str(&render_json_v1(r));
                        if idx + 1 < reports.len() {
                            buf.push_str(",\n");
                        }
                    }
                    buf.push_str("  ]\n}\n");
                    buf
                } else {
                    render_json_v1(&outcome.report)
                }
            }
            OutputFormat::Pretty => {
                if multi_mode {
                    outcomes
                        .iter()
                        .map(|o| {
                            render_pretty_for_cli(
                                &o.report,
                                should_use_color(cli.color),
                                loaded_cfg.config.budgets.max_active_bytes,
                                o.exit_code,
                                cli.mode == CommandMode::Check,
                                should_show_logo(cli.compact),
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                } else {
                    render_pretty_for_cli(
                        &outcome.report,
                        should_use_color(cli.color),
                        loaded_cfg.config.budgets.max_active_bytes,
                        outcome.exit_code,
                        cli.mode == CommandMode::Check,
                        should_show_logo(cli.compact),
                    )
                }
            }
            OutputFormat::Sarif => {
                if inv.runtime_detected_all {
                    render_sarif_multi(&reports)
                } else {
                    render_sarif(&outcome.report)
                }
            }
            OutputFormat::Markdown => {
                if multi_mode {
                    reports
                        .iter()
                        .map(render_markdown)
                        .collect::<Vec<_>>()
                        .join("\n---\n\n")
                } else {
                    render_markdown(&outcome.report)
                }
            }
        }
    };

    let stdout = render_for_fmt(cli.format);
    check_output_size(&stdout)?;

    let mut payloads: Vec<(PathBuf, Option<String>)> = Vec::with_capacity(validated_outputs.len());
    for (fmt, target) in validated_outputs {
        if fmt == cli.format {
            payloads.push((target, None));
        } else {
            let rendered = render_for_fmt(fmt);
            check_output_size(&rendered)?;
            payloads.push((target, Some(rendered)));
        }
    }

    for (target, owned_payload) in payloads {
        let content = owned_payload.as_deref().unwrap_or(&stdout);
        fs_safe::atomic_write_utf8_protected(&target, &protected, content)?;
    }

    Ok(CliExecution {
        exit_code: combined_exit,
        stdout,
        stderr: String::new(),
    })
}

fn build_protected_save_paths(cli: &ParsedCli, scanned_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut protected: Vec<PathBuf> = Vec::new();
    let mut dir_roots: Vec<PathBuf> = Vec::new();
    let mut seen: BTreeSet<Vec<OsString>> = BTreeSet::new();

    let push_unique =
        |out: &mut Vec<PathBuf>, seen: &mut BTreeSet<Vec<OsString>>, path: PathBuf| {
            let key = fs_safe::normalize_for_containment(&path);
            if seen.insert(key) {
                out.push(path);
            }
        };

    dir_roots.push(cli.project.clone());
    push_unique(&mut protected, &mut seen, cli.project.clone());
    if let Some(ref r) = cli.root {
        dir_roots.push(r.clone());
        push_unique(&mut protected, &mut seen, r.clone());
    }
    if let Some(ref cfg_path) = cli.config {
        push_unique(&mut protected, &mut seen, cfg_path.clone());
    }
    for rt in [
        Runtime::Antigravity,
        Runtime::Claude,
        Runtime::OpenCode,
        Runtime::Cursor,
        Runtime::Copilot,
    ] {
        if let Some(def_root) = default_user_config_root(rt) {
            dir_roots.push(def_root.clone());
            push_unique(&mut protected, &mut seen, def_root);
        }
    }
    for cfg_file in default_user_config_files() {
        push_unique(&mut protected, &mut seen, cfg_file);
    }
    if cli.scope == Scope::Effective && cli.root.is_none() {
        if let Some(git_root) = fs_safe::find_git_root(&cli.project) {
            let proj_norm = fs_safe::normalize_for_containment(&cli.project);
            let git_norm = fs_safe::normalize_for_containment(&git_root);
            if proj_norm != git_norm {
                let mut cur = cli.project.parent();
                let mut steps = 0usize;
                while let Some(anc) = cur {
                    if steps >= fs_safe::MAX_DEPTH || !fs_safe::is_path_within(anc, &git_root) {
                        break;
                    }
                    for dot in [
                        ".agents",
                        ".agent",
                        "_agents",
                        "_agent",
                        ".claude",
                        ".opencode",
                        ".cursor",
                    ] {
                        let dp = anc.join(dot);
                        dir_roots.push(dp.clone());
                        push_unique(&mut protected, &mut seen, dp);
                    }
                    for fname in [
                        "AGENTS.md",
                        "GEMINI.md",
                        "CLAUDE.md",
                        "CLAUDE.local.md",
                        ".mcp.json",
                        "opencode.json",
                        "opencode.jsonc",
                        ".cursorrules",
                    ] {
                        push_unique(&mut protected, &mut seen, anc.join(fname));
                    }
                    if fs_safe::normalize_for_containment(anc) == git_norm {
                        break;
                    }
                    cur = anc.parent().filter(|p| *p != anc);
                    steps += 1;
                }
            }
        }
    }
    for p in scanned_paths {
        if dir_roots
            .iter()
            .any(|root| fs_safe::is_path_within(p, root))
        {
            continue;
        }
        push_unique(&mut protected, &mut seen, p.clone());
    }
    protected
}

fn check_output_size(text: &str) -> Result<(), AppError> {
    if text.len() > crate::report::limits::MAX_OUTPUT_BYTES {
        return Err(AppError::new(
            "report_too_large",
            "Encoded report exceeds the output byte limit. No snapshot written.",
        ));
    }
    Ok(())
}

pub fn args_want_json(args: &[OsString]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy();
        if s == "--format=json" {
            return true;
        }
        if s == "--format" && i + 1 < args.len() && args[i + 1].to_string_lossy() == "json" {
            return true;
        }
        i += 1;
    }
    false
}

pub fn parse_args(args: &[OsString]) -> Result<ParsedCli, AppError> {
    parse_invocation(args).map(|inv| inv.cli)
}

fn parse_invocation(args: &[OsString]) -> Result<CliInvocation, AppError> {
    let Some(first) = args.first() else {
        return Err(AppError::new(
            "missing_command",
            "Expected subcommand: 'acg scan' or 'acg check'.",
        ));
    };
    let mode = match first.to_string_lossy().as_ref() {
        "scan" => CommandMode::Scan,
        "check" => CommandMode::Check,
        _ => {
            return Err(AppError::new(
                "unknown_command",
                "Unknown subcommand; expected 'scan' or 'check' (or '--help' / '--version').",
            ));
        }
    };

    let cwd = std::env::current_dir().map_err(|_| {
        AppError::new(
            "cwd_unavailable",
            "Unable to determine current working directory.",
        )
    })?;

    let mut cli = ParsedCli {
        mode,
        runtime_select: RuntimeSelect::Auto,
        runtime_profile: None,
        project: cwd,
        root: None,
        scope: match mode {
            CommandMode::Scan => Scope::Effective,
            CommandMode::Check => Scope::Project,
        },
        config: None,
        format: OutputFormat::Pretty,
        color: ColorChoice::Auto,
        compact: false,
        save: None,
        compare: None,
        no_mcp: false,
        no_path_probe: false,
        strict_path: false,
        scan_examples: false,
        max_active_bytes: None,
        max_skill_fm_bytes: None,
        turns_per_day: 80,
        window_tokens: 200_000,
        fail_on: FailOn::Error,
        skip_policy: SkipPolicy::Warn,
        allow_empty: false,
    };

    let mut out_sarif: Option<PathBuf> = None;
    let mut out_markdown: Option<PathBuf> = None;
    let mut runtime_detected_all = false;
    let mut fail_on_new = false;
    let mut max_prefix_delta_bytes: Option<u64> = None;
    let mut seen_flags: BTreeSet<String> = BTreeSet::new();
    let mut i = 1usize;

    while i < args.len() {
        let raw = &args[i];
        let s = raw.to_string_lossy();
        if s == "--" {
            if i + 1 < args.len() {
                return Err(AppError::new(
                    "unexpected_positional",
                    "Unexpected positional arguments after '--'.",
                ));
            }
            break;
        }
        if !s.starts_with("--") {
            return Err(AppError::new(
                "unexpected_positional",
                "Unexpected positional argument.",
            ));
        }

        let (flag, inline_val): (String, Option<OsString>) =
            if let Some((key, val)) = split_inline_flag(raw) {
                (key, Some(val))
            } else {
                (s.into_owned(), None)
            };

        if !seen_flags.insert(flag.clone()) {
            return Err(AppError::new(
                "duplicate_flag",
                format!("Duplicate CLI flag '{flag}'."),
            ));
        }

        let take_val =
            |idx: &mut usize, inline: Option<OsString>, name: &str| -> Result<OsString, AppError> {
                if let Some(v) = inline {
                    return Ok(v);
                }
                *idx += 1;
                args.get(*idx).cloned().ok_or_else(|| {
                    AppError::new(
                        "missing_flag_value",
                        format!("Flag '{name}' requires a value."),
                    )
                })
            };

        match flag.as_str() {
            "--runtime" => {
                let v = take_val(&mut i, inline_val, "--runtime")?;
                match v.to_string_lossy().as_ref() {
                    "auto" => {
                        runtime_detected_all = false;
                        cli.runtime_select = RuntimeSelect::Auto;
                    }
                    "detected" => {
                        runtime_detected_all = true;
                        cli.runtime_select = RuntimeSelect::Auto;
                    }
                    "antigravity" => {
                        runtime_detected_all = false;
                        cli.runtime_select = RuntimeSelect::Explicit(Runtime::Antigravity);
                    }
                    "claude" => {
                        runtime_detected_all = false;
                        cli.runtime_select = RuntimeSelect::Explicit(Runtime::Claude);
                    }
                    "opencode" => {
                        runtime_detected_all = false;
                        cli.runtime_select = RuntimeSelect::Explicit(Runtime::OpenCode);
                    }
                    "cursor" => {
                        runtime_detected_all = false;
                        cli.runtime_select = RuntimeSelect::Explicit(Runtime::Cursor);
                    }
                    "copilot" => {
                        runtime_detected_all = false;
                        cli.runtime_select = RuntimeSelect::Explicit(Runtime::Copilot);
                    }
                    _ => {
                        return Err(AppError::new(
                            "invalid_flag_value",
                            "Invalid --runtime; expected auto, detected, antigravity, claude, opencode, cursor, or copilot.",
                        ));
                    }
                }
            }
            "--runtime-profile" => {
                let v = take_val(&mut i, inline_val, "--runtime-profile")?;
                let prof = v.to_string_lossy().into_owned();
                if !KNOWN_RUNTIME_PROFILES.contains(&prof.as_str()) {
                    return Err(AppError::new(
                        "invalid_flag_value",
                        "Invalid --runtime-profile; expected antigravity-2026.12, antigravity-2026.12-eager, claude-2026.12, opencode-2026.12, cursor-2026.12, or copilot-2026.12.",
                    ));
                }
                cli.runtime_profile = Some(prof);
            }
            "--project" => {
                let v = take_val(&mut i, inline_val, "--project")?;
                cli.project = PathBuf::from(v);
            }
            "--root" => {
                let v = take_val(&mut i, inline_val, "--root")?;
                cli.root = Some(PathBuf::from(v));
            }
            "--scope" => {
                let v = take_val(&mut i, inline_val, "--scope")?;
                cli.scope = match v.to_string_lossy().as_ref() {
                    "effective" => Scope::Effective,
                    "user" => Scope::User,
                    "project" => Scope::Project,
                    _ => {
                        return Err(AppError::new(
                            "invalid_flag_value",
                            "Invalid --scope; expected effective, user, or project.",
                        ));
                    }
                };
            }
            "--config" => {
                let v = take_val(&mut i, inline_val, "--config")?;
                cli.config = Some(PathBuf::from(v));
            }
            "--format" => {
                let v = take_val(&mut i, inline_val, "--format")?;
                cli.format = match v.to_string_lossy().as_ref() {
                    "pretty" => OutputFormat::Pretty,
                    "json" => OutputFormat::Json,
                    "sarif" => OutputFormat::Sarif,
                    "markdown" => OutputFormat::Markdown,
                    _ => {
                        return Err(AppError::new(
                            "invalid_flag_value",
                            "Invalid --format; expected pretty, json, sarif, or markdown.",
                        ));
                    }
                };
            }
            "--color" => {
                let v = take_val(&mut i, inline_val, "--color")?;
                cli.color = match v.to_string_lossy().as_ref() {
                    "auto" => ColorChoice::Auto,
                    "always" => ColorChoice::Always,
                    "never" => ColorChoice::Never,
                    _ => {
                        return Err(AppError::new(
                            "invalid_flag_value",
                            "Invalid --color; expected auto, always, or never.",
                        ));
                    }
                };
            }
            "--compact" => {
                reject_inline_bool(inline_val, "--compact")?;
                cli.compact = true;
            }
            "--save" => {
                let v = take_val(&mut i, inline_val, "--save")?;
                if v.is_empty() {
                    return Err(AppError::new(
                        "invalid_flag_value",
                        "Flag '--save' requires a non-empty path.",
                    ));
                }
                cli.save = Some(PathBuf::from(v));
            }
            "--out-sarif" => {
                let v = take_val(&mut i, inline_val, "--out-sarif")?;
                if v.is_empty() {
                    return Err(AppError::new(
                        "invalid_flag_value",
                        "Flag '--out-sarif' requires a non-empty path.",
                    ));
                }
                out_sarif = Some(PathBuf::from(v));
            }
            "--out-markdown" => {
                let v = take_val(&mut i, inline_val, "--out-markdown")?;
                if v.is_empty() {
                    return Err(AppError::new(
                        "invalid_flag_value",
                        "Flag '--out-markdown' requires a non-empty path.",
                    ));
                }
                out_markdown = Some(PathBuf::from(v));
            }
            "--compare" => {
                let v = take_val(&mut i, inline_val, "--compare")?;
                cli.compare = Some(PathBuf::from(v));
            }
            "--no-mcp" => {
                reject_inline_bool(inline_val, "--no-mcp")?;
                cli.no_mcp = true;
            }
            "--no-path-probe" => {
                reject_inline_bool(inline_val, "--no-path-probe")?;
                cli.no_path_probe = true;
            }
            "--strict-path" => {
                reject_inline_bool(inline_val, "--strict-path")?;
                cli.strict_path = true;
            }
            "--scan-examples" => {
                reject_inline_bool(inline_val, "--scan-examples")?;
                cli.scan_examples = true;
            }
            "--max-active-bytes" => {
                let v = take_val(&mut i, inline_val, "--max-active-bytes")?;
                let n = parse_positive_u64(&v, "--max-active-bytes")?;
                cli.max_active_bytes = Some(n);
            }
            "--max-skill-fm-bytes" => {
                let v = take_val(&mut i, inline_val, "--max-skill-fm-bytes")?;
                let n = parse_u64(&v, "--max-skill-fm-bytes")?;
                cli.max_skill_fm_bytes = Some(n);
            }
            "--turns-per-day" => {
                let v = take_val(&mut i, inline_val, "--turns-per-day")?;
                cli.turns_per_day = parse_positive_u64(&v, "--turns-per-day")?;
            }
            "--window-tokens" => {
                let v = take_val(&mut i, inline_val, "--window-tokens")?;
                cli.window_tokens = parse_positive_u64(&v, "--window-tokens")?;
            }
            "--fail-on" if mode == CommandMode::Check => {
                let v = take_val(&mut i, inline_val, "--fail-on")?;
                cli.fail_on = match v.to_string_lossy().as_ref() {
                    "error" => FailOn::Error,
                    "warn" => FailOn::Warn,
                    _ => {
                        return Err(AppError::new(
                            "invalid_flag_value",
                            "Invalid --fail-on; expected error or warn.",
                        ));
                    }
                };
            }
            "--skip-policy" if mode == CommandMode::Check => {
                let v = take_val(&mut i, inline_val, "--skip-policy")?;
                cli.skip_policy = match v.to_string_lossy().as_ref() {
                    "ignore" => SkipPolicy::Ignore,
                    "warn" => SkipPolicy::Warn,
                    "fail" => SkipPolicy::Fail,
                    _ => {
                        return Err(AppError::new(
                            "invalid_flag_value",
                            "Invalid --skip-policy; expected ignore, warn, or fail.",
                        ));
                    }
                };
            }
            "--allow-empty" if mode == CommandMode::Check => {
                reject_inline_bool(inline_val, "--allow-empty")?;
                cli.allow_empty = true;
            }
            "--fail-on-new" if mode == CommandMode::Check => {
                reject_inline_bool(inline_val, "--fail-on-new")?;
                fail_on_new = true;
            }
            "--max-prefix-delta-bytes" if mode == CommandMode::Check => {
                let v = take_val(&mut i, inline_val, "--max-prefix-delta-bytes")?;
                max_prefix_delta_bytes = Some(parse_u64(&v, "--max-prefix-delta-bytes")?);
            }
            _ => {
                return Err(AppError::new(
                    "unknown_flag",
                    "Unknown CLI flag (run 'acg --help' for supported flags).",
                ));
            }
        }
        i += 1;
    }

    Ok(CliInvocation {
        cli,
        out_sarif,
        out_markdown,
        runtime_detected_all,
        fail_on_new,
        max_prefix_delta_bytes,
    })
}

fn reject_inline_bool(inline: Option<OsString>, flag: &str) -> Result<(), AppError> {
    if inline.is_some() {
        return Err(AppError::new(
            "unexpected_flag_value",
            format!("Boolean flag '{flag}' does not accept a value."),
        ));
    }
    Ok(())
}

/// Splits `--flag=value` while preserving raw platform `OsString` payloads (incl. non-UTF-8 Unix paths)
/// with zero `unsafe` code.
fn split_inline_flag(raw: &OsStr) -> Option<(String, OsString)> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = raw.as_bytes();
        let eq_idx = bytes.iter().position(|&b| b == b'=')?;
        let key = String::from_utf8_lossy(&bytes[..eq_idx]).into_owned();
        let val = OsStr::from_bytes(&bytes[eq_idx + 1..]).to_os_string();
        Some((key, val))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let wide: Vec<u16> = raw.encode_wide().collect();
        let eq_idx = wide.iter().position(|&u| u == b'=' as u16)?;
        let key = String::from_utf16_lossy(&wide[..eq_idx]);
        let val = OsString::from_wide(&wide[eq_idx + 1..]);
        Some((key, val))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let s = raw.to_string_lossy();
        let eq_idx = s.find('=')?;
        Some((s[..eq_idx].to_string(), OsString::from(&s[eq_idx + 1..])))
    }
}

fn usage_text() -> &'static str {
    concat!(
        "acg - ",
        env!("CARGO_PKG_DESCRIPTION"),
        "\n\
\n\
Usage:\n\
  acg scan  [OPTIONS]\n\
  acg check [OPTIONS]\n\
  acg rules [--format json]\n\
  acg explain <RULE-ID> [--format json]\n\
  acg --help | -h\n\
  acg --version | -V\n\
\n\
Options:\n\
  --runtime <auto|detected|antigravity|claude|opencode|cursor|copilot>  (default: auto)\n\
  --runtime-profile <antigravity-2026.12|antigravity-2026.12-eager|claude-2026.12|opencode-2026.12|cursor-2026.12|copilot-2026.12>\n\
  --project <PATH>             Project directory (default: cwd)\n\
  --root <PATH>                Hermetic user config root override\n\
  --scope <effective|user|project>  (default: effective for scan, project for check)\n\
  --config <PATH>              Trusted out-of-band acg.config.json\n\
  --format <pretty|json|sarif|markdown>  (default: pretty)\n\
  --color <auto|always|never>  (default: auto)\n\
  --compact                    Omit the ANSI logo in rich pretty output (or set ACG_NO_LOGO=1)\n\
  --save <PATH>                Write baseline JSON snapshot (outside protected roots)\n\
  --out-sarif <PATH>           Write SARIF 2.1.0 report file (outside protected roots)\n\
  --out-markdown <PATH>        Write escaped Markdown report file (outside protected roots)\n\
  --compare <PATH>             Compare against baseline JSON snapshot\n\
  --no-mcp                     Skip R04 MCP overhead/probing (R09 still scans MCP files)\n\
  --no-path-probe              Skip PATH executable probing in R04\n\
  --strict-path                Probe shell/env command tokens in R04\n\
  --scan-examples              Raise R09a in closed Markdown fences from warn to error\n\
  --max-active-bytes <N>       Override modeled startup prefix budget (default: 7500)\n\
  --max-skill-fm-bytes <N>     Override per-skill frontmatter budget (default: 220)\n\
  --turns-per-day <N>          Turns/day multiplier for compare delta (default: 80)\n\
  --window-tokens <N>          Context window size for scenario % (default: 200000)\n\
  --fail-on <error|warn>       Check exit threshold (check only, default: error)\n\
  --fail-on-new                Fail only on new or severity-escalated findings vs --compare\n\
  --max-prefix-delta-bytes <N> Fail if prefix grows more than N bytes vs --compare\n\
  --skip-policy <ignore|warn|fail>  Non-security skip exit policy (check only, default: warn)\n\
  --allow-empty                Allow 100% skipped inputs in check (check only)

Exit codes:
  0  Pass (scan completed, or check passed configured gates)
  1  Gate failed (check only: finding/skip threshold or security-relevant skip)
  2  CLI/config/runtime error, report_too_large, or all_inputs_skipped (check without --allow-empty)\n"
    )
}

fn parse_u64(v: &OsString, flag: &str) -> Result<u64, AppError> {
    v.to_string_lossy().parse::<u64>().map_err(|_| {
        AppError::new(
            "invalid_numeric_arg",
            format!("Flag '{flag}' requires a non-negative integer."),
        )
    })
}

fn parse_positive_u64(v: &OsString, flag: &str) -> Result<u64, AppError> {
    let n = parse_u64(v, flag)?;
    if n == 0 {
        return Err(AppError::new(
            "invalid_numeric_arg",
            format!("Flag '{flag}' must be > 0."),
        ));
    }
    Ok(n)
}

fn run_rules_cmd(args: &[OsString]) -> CliExecution {
    let mut format_json = false;
    let mut i = 0usize;
    while i < args.len() {
        let s = args[i].to_string_lossy();
        match s.as_ref() {
            "--help" | "-h" => {
                return CliExecution {
                    exit_code: 0,
                    stdout: "Usage: acg rules [--format json|text]\n".to_string(),
                    stderr: String::new(),
                };
            }
            "--format=json" => format_json = true,
            "--format=text" | "--format=pretty" => format_json = false,
            "--format" => {
                i += 1;
                match args.get(i).map(|v| v.to_string_lossy()) {
                    Some(v) if v == "json" => format_json = true,
                    Some(v) if v == "text" || v == "pretty" => format_json = false,
                    _ => {
                        return cli_err_exec(
                            "invalid_flag_value",
                            "Invalid --format; expected text or json.",
                            false,
                        );
                    }
                }
            }
            _ => {
                return cli_err_exec(
                    "unknown_flag",
                    "Unknown flag for 'acg rules' (expected '--format json').",
                    format_json,
                );
            }
        }
        i += 1;
    }

    if format_json {
        let mut out = String::from("[\n");
        for (idx, d) in crate::rules::catalog::RULE_CATALOG.iter().enumerate() {
            out.push_str(&format_rule_json(d));
            if idx + 1 < crate::rules::catalog::RULE_CATALOG.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("]\n");
        CliExecution {
            exit_code: 0,
            stdout: out,
            stderr: String::new(),
        }
    } else {
        let mut out = String::new();
        for d in crate::rules::catalog::RULE_CATALOG {
            let lock = if d.tamper_locked { " [locked]" } else { "" };
            out.push_str(&format!(
                "{:<5} {:<8} {:<12}{} {}\n",
                d.id, d.default_level, d.category, lock, d.short_desc
            ));
        }
        CliExecution {
            exit_code: 0,
            stdout: out,
            stderr: String::new(),
        }
    }
}

fn run_explain_cmd(args: &[OsString]) -> CliExecution {
    let mut format_json = false;
    let mut rule_id: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let s = args[i].to_string_lossy();
        match s.as_ref() {
            "--help" | "-h" => {
                return CliExecution {
                    exit_code: 0,
                    stdout: "Usage: acg explain <RULE-ID> [--format json|text]\n".to_string(),
                    stderr: String::new(),
                };
            }
            "--format=json" => format_json = true,
            "--format=text" | "--format=pretty" => format_json = false,
            "--format" => {
                i += 1;
                match args.get(i).map(|v| v.to_string_lossy()) {
                    Some(v) if v == "json" => format_json = true,
                    Some(v) if v == "text" || v == "pretty" => format_json = false,
                    _ => {
                        return cli_err_exec(
                            "invalid_flag_value",
                            "Invalid --format; expected text or json.",
                            false,
                        );
                    }
                }
            }
            flag if flag.starts_with("--") => {
                return cli_err_exec(
                    "unknown_flag",
                    "Unknown flag for 'acg explain'.",
                    format_json,
                );
            }
            pos => {
                if rule_id.is_some() {
                    return cli_err_exec(
                        "unexpected_positional",
                        "Expected exactly one rule ID for 'acg explain <RULE-ID>'.",
                        format_json,
                    );
                }
                rule_id = Some(pos.to_owned());
            }
        }
        i += 1;
    }

    let Some(id) = rule_id else {
        return cli_err_exec(
            "missing_rule_id",
            "Missing rule ID. Usage: acg explain <RULE-ID> (run 'acg rules' to list IDs).",
            format_json,
        );
    };
    let Some(desc) = crate::rules::catalog::find_rule(&id) else {
        return cli_err_exec(
            "unknown_rule_id",
            "Unknown rule ID. Run 'acg rules' to list supported rule IDs.",
            format_json,
        );
    };

    let stdout = if format_json {
        format!("{}\n", format_rule_json(desc))
    } else {
        format!(
            "Rule:          {} ({})\nCategory:      {}\nDefault level: {}\nTamper-locked: {}\nSummary:       {}\nRationale:     {}\nRemediation:   {}\n",
            desc.id,
            desc.name,
            desc.category,
            desc.default_level,
            desc.tamper_locked,
            desc.short_desc,
            desc.rationale,
            desc.remediation
        )
    };
    CliExecution {
        exit_code: 0,
        stdout,
        stderr: String::new(),
    }
}

fn cli_err_exec(code: &'static str, message: &str, wants_json: bool) -> CliExecution {
    let safe = AppError::new(code, redact_string(message));
    if wants_json {
        CliExecution {
            exit_code: 2,
            stdout: render_error_json(&safe),
            stderr: String::new(),
        }
    } else {
        CliExecution {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("ERROR [{}]: {}\n", safe.code, safe.message),
        }
    }
}

fn format_rule_json(d: &crate::rules::catalog::RuleDescriptor<'_>) -> String {
    let tags = d
        .tags
        .iter()
        .map(|t| esc_json(t))
        .collect::<Vec<_>>()
        .join(",");
    let sev = d
        .security_severity
        .map(esc_json)
        .unwrap_or_else(|| "null".to_string());
    format!(
        "  {{\"id\":{},\"name\":{},\"category\":{},\"defaultLevel\":{},\"tamperLocked\":{},\"securitySeverity\":{},\"tags\":[{}],\"shortDesc\":{},\"rationale\":{},\"remediation\":{}}}",
        esc_json(d.id),
        esc_json(d.name),
        esc_json(d.category),
        esc_json(d.default_level),
        d.tamper_locked,
        sev,
        tags,
        esc_json(d.short_desc),
        esc_json(d.rationale),
        esc_json(d.remediation)
    )
}

fn esc_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    crate::parse::json::escape_json_str(s, &mut out);
    out
}
