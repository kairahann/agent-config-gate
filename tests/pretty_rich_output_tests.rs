#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::process::Command;

use acg::model::{
    Budget, Category, Completeness, Finding, Layer, PathBase, Range, ReportTruncation, Runtime,
    SavingsScope, ScanReport, Scenarios, Severity,
};
use acg::report::pretty::render_pretty;

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn assert_all_box_lines_82_cols(rendered: &str) {
    let stripped = strip_ansi(rendered);
    for (idx, line) in stripped.lines().enumerate() {
        let starts_box = line.starts_with('╭')
            || line.starts_with('│')
            || line.starts_with('├')
            || line.starts_with('╰')
            || line.starts_with('┃');
        if starts_box {
            let width = line.chars().count();
            assert_eq!(
                width,
                82,
                "box line {} width {} != 82: {:?}",
                idx + 1,
                width,
                line
            );
        }
    }
}

fn sample_report() -> ScanReport {
    ScanReport {
        schema_version: "1.0".to_string(),
        tool_version: "1.0.0".to_string(),
        runtime: Runtime::Antigravity,
        runtime_profile: "antigravity-2026.12".to_string(),
        path_base: PathBase::Project,
        completeness: Completeness::Incomplete,
        unmeasured_sources: Vec::new(),
        skips: Vec::new(),
        suppressed_count: 0,
        budget: Budget {
            modeled_prefix_bytes: 25_883,
            rule_bytes: 210,
            import_bytes: 25_527,
            active_skill_modeled_bytes: 146,
            est_total_save_bytes: 18_383,
            ..Budget::default()
        },
        scenarios: Scenarios {
            proxy_tokenizer: "bytes_div_4".to_string(),
            cold_proxy_tokens_per_turn: 6_470,
            window_tokens_scenario: 200_000,
            window_percent_scenario: 3.23,
        },
        findings: Vec::new(),
        compare: None,
        truncation: None,
    }
}

#[test]
fn plain_mode_preserves_legacy_ascii_format() {
    let project = "tests/corpus/dev/rt_antigravity_triggers_24kb_hooks_manifests/project";
    for color_args in [
        vec![
            "check",
            "--project",
            project,
            "--scope",
            "project",
            "--no-path-probe",
            "--color",
            "never",
        ],
        vec![
            "check",
            "--project",
            project,
            "--scope",
            "project",
            "--no-path-probe",
        ],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_acg"))
            .args(&color_args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.contains('\x1b'));
        assert!(!stdout.contains('╭'));
        assert!(!stdout.contains('▀'));
        assert!(stdout.starts_with(&format!(
            "acg v{} (antigravity / antigravity-2026.12)\n",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(stdout.contains("Budget bar: [########################]"));
    }
}

#[test]
fn rich_mode_renders_truecolor_boxes_budget_bar_and_pointed_logo() {
    let out = Command::new(env!("CARGO_BIN_EXE_acg"))
        .args([
            "check",
            "--project",
            "tests/corpus/dev/rt_antigravity_triggers_24kb_hooks_manifests/project",
            "--scope",
            "project",
            "--no-path-probe",
            "--color",
            "always",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\x1b[38;2;255;90;31m"));
    assert!(stdout.contains("\x1b[48;2;184;59;16m"));
    assert!(stdout.contains(">|<"));
    assert!(stdout.contains("EXIT 1"));
    assert!(stdout.contains("MERGE BLOCKED"));
    assert!(stdout.contains('▀'));
    assert!(stdout.contains("A G E N T   C O N F I G   G A T E"));
    assert!(stdout.contains('▏'));
    assert!(stdout.contains('┃'));
    assert_all_box_lines_82_cols(&stdout);
}

#[test]
fn rich_mode_clean_check_and_scan_footers() {
    let check_out = Command::new(env!("CARGO_BIN_EXE_acg"))
        .args([
            "check",
            "--project",
            "examples/demo/after",
            "--scope",
            "project",
            "--runtime",
            "antigravity",
            "--no-path-probe",
            "--color",
            "always",
        ])
        .output()
        .unwrap();
    assert_eq!(check_out.status.code(), Some(0));
    let check_stdout = String::from_utf8(check_out.stdout).unwrap();
    assert!(check_stdout.contains("EXIT 0"));
    assert!(check_stdout.contains("PASS"));
    assert_all_box_lines_82_cols(&check_stdout);

    let scan_out = Command::new(env!("CARGO_BIN_EXE_acg"))
        .args([
            "scan",
            "--project",
            ".",
            "--scope",
            "project",
            "--no-path-probe",
            "--color",
            "always",
        ])
        .output()
        .unwrap();
    assert_eq!(scan_out.status.code(), Some(0));
    let scan_stdout = String::from_utf8(scan_out.stdout).unwrap();
    assert!(scan_stdout.contains("SCAN"));
    assert!(scan_stdout.contains("REPORT COMPLETE"));
    assert!(scan_stdout.contains("A G E N T   C O N F I G   G A T E"));
    assert_all_box_lines_82_cols(&scan_stdout);
}

#[test]
fn rich_mode_security_skips_are_accented() {
    let out = Command::new(env!("CARGO_BIN_EXE_acg"))
        .args([
            "check",
            "--project",
            "tests/corpus/dev/sec_p02_runtime_spoof_and_security_skips/project",
            "--scope",
            "project",
            "--no-path-probe",
            "--color",
            "always",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("[SECURITY]"));
    assert!(stdout.contains('┃'));
    assert!(stdout.contains("EXIT 1"));
    assert!(stdout.contains("MERGE BLOCKED"));
    assert_all_box_lines_82_cols(&stdout);
}

#[test]
fn rich_mode_handles_utf8_long_paths_and_strips_c0_esc_controls() {
    let mut report = sample_report();
    let long_path = format!(".agents/rules/{}.md", "a".repeat(220));
    report.findings.push(Finding {
        rule_id: "R08a".to_string(),
        fingerprint: "fp1".to_string(),
        severity: Severity::Error,
        category: Category::Frontmatter,
        layer: Layer::Project,
        file: Some(format!("{long_path}\x1b[31m")),
        range: Some(Range {
            start_line: 1,
            end_line: 1,
            start_col: 1,
            end_col: 10,
        }),
        related_locations: Vec::new(),
        matched_bytes: 10,
        est_save_bytes: 0,
        savings_scope: SavingsScope::None,
        message:
            "Türkçe karakter testi: ğüşöçı İ \x1b[31mINJECT\x1b[0m \u{0007} ve çok uzun bir değer "
                .repeat(2),
        suggestion: format!("Fix \x1b[32moverride\x1b[0m {}", "x".repeat(120)),
        suppressed: false,
        byte_span: None,
    });
    let rendered = render_pretty(&report, true, 7_500);
    assert!(!rendered.contains("\x1b[31m"));
    assert!(!rendered.contains("\x1b[32m"));
    assert!(!rendered.contains('\u{0007}'));
    assert!(rendered.contains("Türkçe"));
    assert_all_box_lines_82_cols(&rendered);
}

#[test]
fn rich_mode_renders_truncation_notice_without_overflow() {
    let mut report = sample_report();
    let mut omitted_by_rule = BTreeMap::new();
    omitted_by_rule.insert("R02".to_string(), 17);
    report.truncation = Some(ReportTruncation {
        omitted_findings: 17,
        omitted_skips: 3,
        omitted_sources: 1,
        omitted_by_rule,
    });
    let rendered = render_pretty(&report, true, 7_500);
    assert!(rendered.contains("reportTruncated"));
    assert!(rendered.contains("R02: 17."));
    assert_all_box_lines_82_cols(&rendered);
}

#[test]
fn rich_mode_handles_extreme_byte_counts_and_empty_fields() {
    let mut report = sample_report();
    report.budget.modeled_prefix_bytes = u64::MAX;
    report.budget.rule_bytes = u64::MAX;
    report.budget.import_bytes = u64::MAX;
    report.budget.active_skill_modeled_bytes = u64::MAX;
    report.budget.est_total_save_bytes = u64::MAX;
    report.tool_version = "1.0.0-very-long-version-string".to_string();
    report.findings.push(Finding {
        rule_id: "R".repeat(80),
        fingerprint: "fp2".to_string(),
        severity: Severity::Warn,
        category: Category::Hygiene,
        layer: Layer::Project,
        file: None,
        range: None,
        related_locations: Vec::new(),
        matched_bytes: 0,
        est_save_bytes: 0,
        savings_scope: SavingsScope::None,
        message: String::new(),
        suggestion: String::new(),
        suppressed: false,
        byte_span: None,
    });
    let rendered = render_pretty(&report, true, u64::MAX - 1);
    assert_all_box_lines_82_cols(&rendered);
}

#[test]
fn compact_flag_and_env_omit_logo_but_keep_82_col_boxes() {
    let base_args = [
        "check",
        "--project",
        "examples/demo/after",
        "--scope",
        "project",
        "--runtime",
        "antigravity",
        "--no-path-probe",
        "--color",
        "always",
    ];

    let compact_out = Command::new(env!("CARGO_BIN_EXE_acg"))
        .args(base_args)
        .arg("--compact")
        .env_remove("ACG_NO_LOGO")
        .output()
        .unwrap();
    assert_eq!(compact_out.status.code(), Some(0));
    let compact_stdout = String::from_utf8(compact_out.stdout).unwrap();
    assert!(compact_stdout.contains("EXIT 0"));
    assert!(compact_stdout.contains("PASS"));
    assert!(!compact_stdout.contains('▀'));
    assert!(!compact_stdout.contains("A G E N T   C O N F I G   G A T E"));
    assert_all_box_lines_82_cols(&compact_stdout);

    let env_off = Command::new(env!("CARGO_BIN_EXE_acg"))
        .args(base_args)
        .env("ACG_NO_LOGO", "1")
        .output()
        .unwrap();
    assert_eq!(env_off.status.code(), Some(0));
    let env_off_stdout = String::from_utf8(env_off.stdout).unwrap();
    assert!(!env_off_stdout.contains('▀'));
    assert!(!env_off_stdout.contains("A G E N T   C O N F I G   G A T E"));
    assert_all_box_lines_82_cols(&env_off_stdout);

    let env_zero = Command::new(env!("CARGO_BIN_EXE_acg"))
        .args(base_args)
        .env("ACG_NO_LOGO", "0")
        .output()
        .unwrap();
    assert_eq!(env_zero.status.code(), Some(0));
    let env_zero_stdout = String::from_utf8(env_zero.stdout).unwrap();
    assert!(env_zero_stdout.contains('▀'));
    assert!(env_zero_stdout.contains("A G E N T   C O N F I G   G A T E"));
    assert_all_box_lines_82_cols(&env_zero_stdout);

    let bad_bool = Command::new(env!("CARGO_BIN_EXE_acg"))
        .args(base_args)
        .arg("--compact=true")
        .output()
        .unwrap();
    assert_eq!(bad_bool.status.code(), Some(2));
    let bad_stderr = String::from_utf8(bad_bool.stderr).unwrap();
    assert!(bad_stderr.contains("unexpected_flag_value"), "{bad_stderr}");
}

#[test]
fn unsupported_runtime_markers_surface_in_auto_and_silence_on_explicit() {
    use acg::parse::json::{parse_json, JsonMode};
    use std::fs;

    let tmp = std::env::temp_dir().join(format!("acg-unsupported-rt-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join(".cursor/rules")).unwrap();
    fs::create_dir_all(tmp.join(".github")).unwrap();
    fs::create_dir_all(tmp.join(".codex")).unwrap();
    fs::write(tmp.join("CLAUDE.md"), "# Clean project\n").unwrap();
    fs::write(tmp.join(".github/copilot-instructions.md"), "# Copilot\n").unwrap();

    let run = |runtime: &str, format: &str, color: &str| -> (Option<i32>, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_acg"))
            .args([
                "check",
                "--project",
                tmp.to_str().unwrap(),
                "--scope",
                "project",
                "--runtime",
                runtime,
                "--format",
                format,
                "--color",
                color,
                "--no-path-probe",
            ])
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap())
    };

    let (code, json_out) = run("auto", "json", "never");
    assert_eq!(code, Some(0), "{json_out}");
    let doc = parse_json(&json_out, JsonMode::Strict).unwrap();
    let obj = doc.as_object().unwrap();
    assert_eq!(obj["completeness"].as_str(), Some("complete"));
    let sources: Vec<&str> = obj["unmeasuredSources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for expected in [
        "unsupported_runtime_detected:cursor",
        "unsupported_runtime_detected:copilot",
        "unsupported_runtime_detected:codex",
    ] {
        assert!(sources.contains(&expected), "{sources:?}");
    }

    let (code, plain_out) = run("auto", "pretty", "never");
    assert_eq!(code, Some(0), "{plain_out}");
    assert!(
        plain_out.contains("Note: detected unsupported runtime config (cursor, copilot, codex)"),
        "{plain_out}"
    );

    let (code, rich_out) = run("auto", "pretty", "always");
    assert_eq!(code, Some(0), "{rich_out}");
    assert!(rich_out.contains("[info] scope notice"), "{rich_out}");
    assert!(rich_out.contains("cursor, copilot, codex"), "{rich_out}");
    assert_all_box_lines_82_cols(&rich_out);

    let (code, md_out) = run("auto", "markdown", "never");
    assert_eq!(code, Some(0), "{md_out}");
    assert!(md_out.contains("### Unmeasured Sources"), "{md_out}");
    assert!(
        md_out.contains(r"unsupported\_runtime\_detected:cursor")
            && md_out.contains(r"unsupported\_runtime\_detected:copilot")
            && md_out.contains(r"unsupported\_runtime\_detected:codex"),
        "{md_out}"
    );

    let (code, explicit_json) = run("claude", "json", "never");
    assert_eq!(code, Some(0), "{explicit_json}");
    assert!(!explicit_json.contains("unsupported_runtime_detected:"));
    let (code, explicit_pretty) = run("claude", "pretty", "never");
    assert_eq!(code, Some(0), "{explicit_pretty}");
    assert!(!explicit_pretty.contains("detected unsupported runtime config"));

    let alt = std::env::temp_dir().join(format!("acg-unsupported-alt-{}", std::process::id()));
    let _ = fs::remove_dir_all(&alt);
    fs::create_dir_all(alt.join(".github/instructions")).unwrap();
    fs::write(alt.join("AGENTS.md"), "# Shared rules\n").unwrap();
    fs::write(alt.join(".cursorrules"), "Be terse.\n").unwrap();
    let alt_out = Command::new(env!("CARGO_BIN_EXE_acg"))
        .args([
            "check",
            "--project",
            alt.to_str().unwrap(),
            "--scope",
            "project",
            "--runtime",
            "auto",
            "--format",
            "json",
            "--no-path-probe",
        ])
        .output()
        .unwrap();
    assert_eq!(alt_out.status.code(), Some(0));
    let alt_stdout = String::from_utf8(alt_out.stdout).unwrap();
    assert!(
        alt_stdout.contains("unsupported_runtime_detected:cursor"),
        "{alt_stdout}"
    );
    assert!(
        alt_stdout.contains("unsupported_runtime_detected:copilot"),
        "{alt_stdout}"
    );
    assert!(
        !alt_stdout.contains("unsupported_runtime_detected:codex"),
        "AGENTS.md alone must not trigger codex notice: {alt_stdout}"
    );

    let _ = fs::remove_dir_all(&tmp);
    let _ = fs::remove_dir_all(&alt);
}

#[test]
fn unsupported_runtime_notice_strips_c0_deduplicates_and_wraps() {
    let mut report = sample_report();
    report.unmeasured_sources = vec![
        "unsupported_runtime_detected:cursor\x1b[31m\u{0007}".to_string(),
        "unsupported_runtime_detected:cursor".to_string(),
        format!("unsupported_runtime_detected:{}", "x".repeat(90)),
    ];
    let plain = render_pretty(&report, false, 7_500);
    assert!(!plain.contains("\x1b[31m"));
    assert!(!plain.contains('\u{0007}'));
    assert!(plain.contains("cursor"));
    assert_eq!(plain.matches("unsupported runtime config").count(), 1);
    assert!(
        !plain.contains("(cursor, cursor"),
        "expected deduplicated scope notice: {plain}"
    );

    let rich = render_pretty(&report, true, 7_500);
    assert!(!rich.contains("\x1b[31m"));
    assert!(!rich.contains('\u{0007}'));
    assert!(rich.contains("[info] scope notice"));
    assert_all_box_lines_82_cols(&rich);
}
