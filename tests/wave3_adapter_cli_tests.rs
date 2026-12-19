#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use acg::adapter::AdapterRequest;
use acg::cli::run_with_args;
use acg::config::AcgConfig;
use acg::engine::{run_engine, CommandMode, EngineOptions, FailOn, SkipPolicy};
use acg::fs_safe::{self, ReadBudget};
use acg::model::{Runtime, RuntimeSelect, Scope, SkipCode};
use acg::parse::json::{parse_json, JsonMode};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("acg-w3-adp-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_check(proj: &Path, runtime: &str, scope: &str, extra: &[&str]) -> (i32, String) {
    let mut args = vec![
        "check",
        "--runtime",
        runtime,
        "--scope",
        scope,
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ];
    args.extend_from_slice(extra);
    let exec = run_with_args(&os_args(&args));
    (exec.exit_code, exec.stdout)
}

#[test]
fn antigravity_wave2_adapter_cases() {
    let tmp = temp_dir("ag-w2");
    let root_ws = tmp.join("ws");
    let sub_pkg = root_ws.join("packages/app");
    fs::create_dir_all(root_ws.join(".agents/extra-rules")).unwrap();
    fs::create_dir_all(sub_pkg.join(".agents/skills/s1/includes")).unwrap();

    // Non-Git ancestor walk + 1-level rules.json manifest entry + skill include + per-server eager
    fs::write(root_ws.join("AGENTS.md"), "# Ancestor policy\n").unwrap();
    fs::write(
        root_ws.join(".agents/rules.json"),
        r#"{"entries":["extra-rules/manifest-rule.md"]}"#,
    )
    .unwrap();
    fs::write(
        root_ws.join(".agents/extra-rules/manifest-rule.md"),
        "---\ntrigger: always_on\n---\nManifest rule body.\n",
    )
    .unwrap();
    fs::write(
        sub_pkg.join(".agents/skills/s1/SKILL.md"),
        "---\nname: s1\ndescription: Skill one.\n---\nSee @[inc](includes/missing.md)\n",
    )
    .unwrap();
    fs::write(
        sub_pkg.join(".agents/mcp_config.json"),
        r#"{"mcpServers":{"e":{"command":"node","eager":true}}}"#,
    )
    .unwrap();

    let (ec, out) = run_check(
        &sub_pkg,
        "antigravity",
        "effective",
        &["--root", tmp.join("uroot").to_str().unwrap()],
    );
    // Note: passing --root isolates user root and also bounds ancestor walk to project_root;
    // test skill include R10 error + per-server eager (mcpDeferredByDefault stays true!).
    assert_eq!(ec, 1, "Missing skill include must emit R10 error: {out}");
    let doc = parse_json(&out, JsonMode::Strict).unwrap();
    let obj = doc.as_object().unwrap();
    let findings = obj["findings"].as_array().unwrap();
    assert!(findings
        .iter()
        .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R10")));
    assert_eq!(
        obj["budget"].as_object().unwrap()["mcpDeferredByDefault"].as_bool(),
        Some(true),
        "Per-server eager:true must NOT flip global mcpDeferredByDefault"
    );

    // Non-Git ancestor walk bounded hermetically at root_ws (decoy parent above root_ws must never be read)
    let fake_home = tmp.join("fake-home");
    fs::create_dir_all(&fake_home).unwrap();
    fs::write(
        tmp.join("AGENTS.md"),
        concat!(
            "Decoy parent secret ghp_",
            "DecoyParentAboveBoundary0123456789abcd\n"
        ),
    )
    .unwrap();
    let anc_outcome = run_engine(
        &EngineOptions {
            mode: CommandMode::Scan,
            adapter: AdapterRequest {
                runtime_select: RuntimeSelect::Explicit(Runtime::Antigravity),
                runtime_profile_override: None,
                project_root: sub_pkg.clone(),
                user_root_override: Some(fake_home),
                ancestor_stop_root: Some(root_ws.clone()),
                scope: Scope::Effective,
                no_mcp: false,
            },
            fail_on: FailOn::Error,
            skip_policy: SkipPolicy::Warn,
            allow_empty: false,
            scan_examples: false,
            no_path_probe: true,
            strict_path: false,
            turns_per_day: 80,
            window_tokens: 200_000,
            compare_path: None,
        },
        &AcgConfig::default(),
        &[],
    )
    .unwrap();
    assert_eq!(anc_outcome.exit_code, 0);
    let anc_prefix = anc_outcome.report.budget.rule_bytes;
    assert!(
        anc_prefix >= 20,
        "Non-Git ancestor walk bounded at root_ws must include ancestor AGENTS.md + manifest rule (got {anc_prefix} B)"
    );
    assert!(
        !anc_outcome
            .report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("R09")),
        "Decoy parent above ancestor_stop_root must never be scanned: {:?}",
        anc_outcome.report.findings
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn skill_overlap_includes_exact_half_but_not_smaller_subsets() {
    let project = temp_dir("overlap-boundary");
    for (name, description) in [
        ("short", "Alpha beta gamma delta"),
        ("double", "alpha-beta gamma delta five six seven eight"),
        (
            "longer",
            "alpha beta gamma delta red blue green white black",
        ),
    ] {
        let dir = project.join(".agents/skills").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: {name}\ndescription: {description}\n---\n# Instructions\n"),
        )
        .unwrap();
    }
    let (code, out) = run_check(&project, "antigravity", "project", &[]);
    assert_eq!(code, 0);
    let report = parse_json(&out, JsonMode::Strict).unwrap();
    let mut overlaps = report.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f.as_object())
        .filter(|f| f["ruleId"].as_str() == Some("R03"));
    let message = overlaps.next().unwrap()["message"].as_str().unwrap();
    assert!(
        message.contains("double/")
            && message.contains("short/")
            && message.contains("Jaccard=0.50")
    );
    assert!(overlaps.next().is_none());
    fs::remove_dir_all(project).unwrap();
}

#[test]
fn claude_description_limit_uses_scalars_but_reports_utf8_bytes() {
    let proj = temp_dir("r12b-units");
    let skill = proj.join(".claude/skills/style");
    fs::create_dir_all(&skill).unwrap();
    fs::write(
        proj.join(".claude/settings.json"),
        r#"{"skillListingMaxDescChars":4}"#,
    )
    .unwrap();
    // The first four Unicode scalars are retained across both fields.
    for (desc, when, matched, saved) in [
        ("é", "東", 5, 0),
        ("é東", "😀a", 10, 0),
        ("abc", "de", 5, 1),
        ("é東", "😀a界", 13, 3),
        ("abçd😀", "é", 11, 6),
        ("a\u{301}bc", "東😀", 12, 7),
    ] {
        fs::write(skill.join("SKILL.md"), format!("---\nname: style\ndescription: {desc}\nwhen_to_use: {when}\n---\nUse short names.\n")).unwrap();
        for format in ["json", "sarif"] {
            let exec = run_with_args(&os_args(&[
                "check",
                "--project",
                proj.to_str().unwrap(),
                "--runtime",
                "claude",
                "--format",
                format,
                "--no-path-probe",
            ]));
            assert_eq!(exec.exit_code, 0);
            let doc = parse_json(&exec.stdout, JsonMode::Strict).unwrap();
            let obj = doc.as_object().unwrap();
            let results = if format == "json" {
                assert_eq!(
                    obj["budget"].as_object().unwrap()["estTotalSaveBytes"].as_u64(),
                    Some(saved)
                );
                &obj["findings"]
            } else {
                &obj["runs"].as_array().unwrap()[0].as_object().unwrap()["results"]
            };
            let finding = results
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|r| r.as_object())
                .find(|r| r["ruleId"].as_str() == Some("R12b"));
            assert_eq!(finding.is_some(), saved > 0, "{desc} {when}");
            if let Some(f) = finding {
                let metrics = if format == "json" {
                    f
                } else {
                    f["properties"].as_object().unwrap()
                };
                assert_eq!(metrics["matchedBytes"].as_u64(), Some(matched));
                assert_eq!(metrics["estSaveBytes"].as_u64(), Some(saved));
            }
        }
    }
    fs::remove_dir_all(proj).unwrap();
}

#[test]
fn claude_wave2_adapter_cases() {
    let tmp = temp_dir("cl-w2");
    let uroot = tmp.join("uroot");
    let proj = tmp.join("proj");
    let sub = proj.join("packages/ui");
    fs::create_dir_all(&uroot).unwrap();
    fs::create_dir_all(proj.join(".git")).unwrap();
    fs::create_dir_all(proj.join(".claude/commands")).unwrap();
    fs::create_dir_all(sub.join(".claude/commands")).unwrap();
    fs::create_dir_all(sub.join("nested")).unwrap();
    fs::create_dir_all(sub.join("excluded")).unwrap();

    // Build project slug matching compute_project_slugs
    let canon_sub = fs::canonicalize(&sub).unwrap_or_else(|_| sub.clone());
    let raw = canon_sub.to_string_lossy();
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\"))
        .unwrap_or(&raw);
    let slug: String = stripped
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    fs::create_dir_all(uroot.join("projects").join(&slug).join("memory")).unwrap();
    fs::create_dir_all(uroot.join("projects/other-unrelated-slug/memory")).unwrap();
    fs::write(
        uroot.join("projects").join(&slug).join("memory/MEMORY.md"),
        "Matched slug memory note.\n",
    )
    .unwrap();
    // Clean 500-byte unrelated slug memory: must NOT be counted into modeled ruleBytes
    fs::write(
        uroot.join("projects/other-unrelated-slug/memory/MEMORY.md"),
        "Unrelated project memory note kept clean.\n".repeat(12),
    )
    .unwrap();

    let excl_abs = fs_safe::normalize_slash_str(&sub.join("excluded/abs-only.md"));
    fs::write(
        sub.join(".claude/settings.json"),
        format!(r#"{{"claudeMdExcludes":["**/excluded/rel/**","{excl_abs}"]}}"#),
    )
    .unwrap();
    fs::write(
        sub.join(".claude/commands/deploy-check.md"),
        "# Deploy Check Command\n",
    )
    .unwrap();
    fs::write(sub.join("CLAUDE.md"), "Run /deploy-check before release.\n").unwrap();
    fs::write(sub.join("nested/AGENTS.md"), "# Nested fallback rule\n").unwrap();
    fs::create_dir_all(sub.join("excluded/rel")).unwrap();
    fs::write(
        sub.join("excluded/rel/CLAUDE.md"),
        "# Excluded rel\n".repeat(20),
    )
    .unwrap();
    fs::write(
        sub.join("excluded/abs-only.md"),
        "# Excluded abs\n".repeat(20),
    )
    .unwrap();

    let (ec, out) = run_check(
        &sub,
        "claude",
        "effective",
        &["--root", uroot.to_str().unwrap()],
    );
    assert_eq!(ec, 0, "Valid Claude Wave 2 fixture must pass: {out}");
    let doc = parse_json(&out, JsonMode::Strict).unwrap();
    let obj = doc.as_object().unwrap();
    let findings = obj["findings"].as_array().unwrap();
    assert!(
        !findings
            .iter()
            .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R05")),
        "/deploy-check from .claude/commands/deploy-check.md must be known: {out}"
    );
    let rule_bytes = obj["budget"].as_object().unwrap()["ruleBytes"]
        .as_u64()
        .unwrap();
    assert!(
        (60..200).contains(&rule_bytes),
        "Matched slug MEMORY.md + CLAUDE.md + nested AGENTS.md (excluding unrelated 500B slug & excluded files) expected in 60..200 B (got {rule_bytes})"
    );

    // Parent .claude/settings.json & .claude/commands/ walk up to .git root, hermetically bounded at `proj`
    // with a decoy parent `.claude/` above `proj` that must never leak into findings or skips.
    fs::create_dir_all(tmp.join(".claude")).unwrap();
    fs::write(
        tmp.join("CLAUDE.md"),
        concat!(
            "Decoy host-like parent secret ghp_",
            "DecoyClaudeParent0123456789abcdefghi\n"
        ),
    )
    .unwrap();
    fs::write(
        tmp.join(".claude/settings.json"),
        concat!(
            r#"{"env":{"LEAK":"ghp_"#,
            r#"DecoyClaudeSettings0123456789abcdefg"}}"#
        ),
    )
    .unwrap();
    fs::write(
        proj.join(".claude/commands/parent-cmd.md"),
        "# Parent Git-Root Command\n",
    )
    .unwrap();
    fs::write(
        proj.join(".claude/settings.json"),
        r#"{"skillListingMaxDescChars":512}"#,
    )
    .unwrap();
    fs::write(
        sub.join("CLAUDE.md"),
        "Run /deploy-check and /parent-cmd before release.\n",
    )
    .unwrap();
    let parent_outcome = run_engine(
        &EngineOptions {
            mode: CommandMode::Scan,
            adapter: AdapterRequest {
                runtime_select: RuntimeSelect::Explicit(Runtime::Claude),
                runtime_profile_override: None,
                project_root: sub.clone(),
                user_root_override: Some(uroot.clone()),
                ancestor_stop_root: Some(proj.clone()),
                scope: Scope::Effective,
                no_mcp: false,
            },
            fail_on: FailOn::Error,
            skip_policy: SkipPolicy::Warn,
            allow_empty: false,
            scan_examples: false,
            no_path_probe: true,
            strict_path: false,
            turns_per_day: 80,
            window_tokens: 200_000,
            compare_path: None,
        },
        &AcgConfig::default(),
        &[],
    )
    .unwrap();
    assert_eq!(parent_outcome.exit_code, 0);
    assert!(
        !parent_outcome
            .report
            .findings
            .iter()
            .any(|f| f.rule_id == "R05" && f.layer == acg::model::Layer::Project),
        "/parent-cmd from git-root .claude/commands/ must resolve in project layer: {:?}",
        parent_outcome.report.findings
    );
    assert!(
        !parent_outcome
            .report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("R09")),
        "Decoy parent .claude/ above boundary must never be scanned: {:?}",
        parent_outcome.report.findings
    );
    for f in &parent_outcome.report.findings {
        if let Some(ref p) = f.file {
            assert!(
                !p.starts_with("../../../"),
                "Finding path escaped synthetic fixture boundary: {p}"
            );
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn opencode_wave2_adapter_cases() {
    let tmp = temp_dir("oc-w2");
    let proj = tmp.join("proj");
    fs::create_dir_all(proj.join(".opencode/custom-skills/s1")).unwrap();
    fs::create_dir_all(proj.join(".opencode/skills/nested/extra")).unwrap();
    fs::write(proj.join("AGENTS.md"), "# OpenCode Project\n").unwrap();

    // Missing instruction target, zero-match glob, configured skills array + remote URL,
    // and spec-narrowed skill discovery (ignores .opencode/skills/nested/extra/not-a-skill.md)
    fs::write(
        proj.join("opencode.json"),
        r#"{
  "instructions": ["missing-inst.md", "does-not-match/*.md"],
  "skills": [
    ".opencode/custom-skills",
    "https://skills.example.test/catalog.json"
  ]
}"#,
    )
    .unwrap();
    fs::write(
        proj.join(".opencode/custom-skills/s1/SKILL.md"),
        "---\nname: s1\ndescription: Custom configured skill.\n---\n# Body\n",
    )
    .unwrap();
    fs::write(
        proj.join(".opencode/skills/nested/extra/not-a-skill.md"),
        "Nested non-SKILL markdown ignored by OpenCode spec.\n",
    )
    .unwrap();

    let (ec, out) = run_check(&proj, "opencode", "project", &[]);
    assert_eq!(
        ec, 1,
        "Missing OpenCode instruction & zero-match glob must emit R10 error: {out}"
    );
    let doc = parse_json(&out, JsonMode::Strict).unwrap();
    let obj = doc.as_object().unwrap();
    let r10_cnt = obj["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R10"))
        .count();
    assert_eq!(
        r10_cnt, 2,
        "Expected 2 R10 findings (missing instruction + zero-match glob): {out}"
    );
    assert!(obj["skips"].as_array().unwrap().iter().any(|s| {
        s.as_object().unwrap()["code"].as_str() == Some("incomplete_remote_instructions")
    }));
    assert!(
        obj["budget"].as_object().unwrap()["activeSkillModeledBytes"]
            .as_u64()
            .unwrap()
            > 0,
        "Configured local skills array dir must load s1/SKILL.md"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_flag_matrix_and_user_scope_per_runtime() {
    let tmp = temp_dir("cli-matrix");

    // 1. Warn-only project (R02 duplicate line) + non-security skip (incomplete_remote_instructions)
    let warn_proj = tmp.join("warn-proj");
    fs::create_dir_all(&warn_proj).unwrap();
    fs::write(
        warn_proj.join("AGENTS.md"),
        "# Core\n\
         Deterministic rule line that is duplicated exactly here.\n\
         Deterministic rule line that is duplicated exactly here.\n\
         Remote: @[r](https://example.test/remote.md)\n",
    )
    .unwrap();

    let (ec_ew, _) = run_check(
        &warn_proj,
        "antigravity",
        "project",
        &["--fail-on", "error", "--skip-policy", "warn"],
    );
    assert_eq!(
        ec_ew, 0,
        "--fail-on error + --skip-policy warn allows warn findings & non-sec skips"
    );

    let (ec_ww, _) = run_check(
        &warn_proj,
        "antigravity",
        "project",
        &["--fail-on", "warn", "--skip-policy", "ignore"],
    );
    assert_eq!(
        ec_ww, 1,
        "--fail-on warn must fail on R02 warn even with --skip-policy ignore"
    );

    let (ec_ef, _) = run_check(
        &warn_proj,
        "antigravity",
        "project",
        &["--fail-on", "error", "--skip-policy", "fail"],
    );
    assert_eq!(
        ec_ef, 1,
        "--skip-policy fail must fail on non-security skip"
    );

    // 2. Security-relevant skip ALWAYS fails check even with --fail-on error --skip-policy ignore
    let sec_skip_proj = tmp.join("sec-skip");
    fs::create_dir_all(sec_skip_proj.join(".agents")).unwrap();
    fs::write(sec_skip_proj.join("AGENTS.md"), "# Clean\n").unwrap();
    fs::write(sec_skip_proj.join(".agents/mcp_config.json"), "{ bad json").unwrap();
    let (ec_sec, _) = run_check(
        &sec_skip_proj,
        "antigravity",
        "project",
        &["--fail-on", "error", "--skip-policy", "ignore"],
    );
    assert_eq!(
        ec_sec, 1,
        "securityRelevant skip must fail closed even under --skip-policy ignore"
    );

    // 3. --scope user --root <tmp> across all 3 runtimes
    let uroot = tmp.join("uroot");
    let empty_proj = tmp.join("empty-proj");
    fs::create_dir_all(&uroot).unwrap();
    fs::create_dir_all(&empty_proj).unwrap();
    fs::write(uroot.join("GEMINI.md"), "# AG user\n").unwrap();
    fs::write(uroot.join("CLAUDE.md"), "# CL user\n").unwrap();
    fs::write(uroot.join("opencode.json"), r#"{"mcp":{}}"#).unwrap();

    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out) = run_check(
            &empty_proj,
            rt,
            "user",
            &["--root", uroot.to_str().unwrap()],
        );
        assert_eq!(ec, 0, "--scope user failed for {rt}: {out}");
        let doc = parse_json(&out, JsonMode::Strict).unwrap();
        assert_eq!(doc.as_object().unwrap()["runtime"].as_str(), Some(rt));
        assert_eq!(doc.as_object().unwrap()["pathBase"].as_str(), Some("root"));
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn security_relevant_skip_codes_coverage() {
    let tmp = temp_dir("skips");

    let check_skip = |proj: &Path, expected_code: &str| {
        let (ec, out) = run_check(proj, "antigravity", "project", &[]);
        assert_eq!(ec, 1, "Skip {expected_code} must fail check: {out}");
        let doc = parse_json(&out, JsonMode::Strict).unwrap();
        let skips = doc.as_object().unwrap()["skips"].as_array().unwrap();
        assert!(
            skips.iter().any(|s| {
                let so = s.as_object().unwrap();
                so["code"].as_str() == Some(expected_code)
                    && so["securityRelevant"].as_bool() == Some(true)
            }),
            "Missing securityRelevant skip '{expected_code}': {out}"
        );
    };

    // 1. file_too_large (> 2 MiB)
    let p_big = tmp.join("p-big");
    fs::create_dir_all(p_big.join(".agents/rules")).unwrap();
    fs::write(p_big.join("AGENTS.md"), "# Clean\n").unwrap();
    fs::write(
        p_big.join(".agents/rules/big.md"),
        "x".repeat(2 * 1024 * 1024 + 64),
    )
    .unwrap();
    check_skip(&p_big, "file_too_large");

    // 2. max_depth_cap (> 16 nested dirs)
    let p_depth = tmp.join("p-depth");
    let mut deep = p_depth.join(".agents/rules");
    for i in 0..18 {
        deep = deep.join(format!("d{i}"));
    }
    fs::create_dir_all(&deep).unwrap();
    fs::write(p_depth.join("AGENTS.md"), "# Root\n").unwrap();
    fs::write(deep.join("r.md"), "---\ntrigger: always_on\n---\n# Deep\n").unwrap();
    check_skip(&p_depth, "max_depth_cap");

    // 3. lone_surrogate in target JSON
    let p_surr = tmp.join("p-surr");
    fs::create_dir_all(p_surr.join(".agents")).unwrap();
    fs::write(p_surr.join("AGENTS.md"), "# Clean\n").unwrap();
    fs::write(
        p_surr.join(".agents/mcp_config.json"),
        r#"{"mcpServers":{"s":{"command":"node","args":["\uD800"]}}}"#,
    )
    .unwrap();
    check_skip(&p_surr, "lone_surrogate");

    // 4. json_depth_cap (> 128 nested arrays/objects)
    let p_jdepth = tmp.join("p-jdepth");
    fs::create_dir_all(p_jdepth.join(".agents")).unwrap();
    fs::write(p_jdepth.join("AGENTS.md"), "# Clean\n").unwrap();
    let deep_json = format!(
        "{}{}{}",
        r#"{"mcpServers":{"s":{"command":"node","args":"#,
        "[".repeat(135) + &"]".repeat(135),
        r#"}}}"#
    );
    fs::write(p_jdepth.join(".agents/mcp_config.json"), deep_json).unwrap();
    check_skip(&p_jdepth, "json_depth_cap");

    // 5. ac_match_cap_reached (10,050 ghp_ decoys)
    let p_ac = tmp.join("p-ac");
    fs::create_dir_all(&p_ac).unwrap();
    fs::write(p_ac.join("AGENTS.md"), "ghp_ ".repeat(10_050)).unwrap();
    check_skip(&p_ac, "ac_match_cap_reached");

    // 6. max_files_cap via ReadBudget boundary
    let mut full_budget = ReadBudget {
        files_read: fs_safe::MAX_FILES,
        total_bytes_read: 0,
    };
    let max_files_err =
        fs_safe::safe_read_utf8(&p_ac.join("AGENTS.md"), "AGENTS.md", &mut full_budget)
            .expect_err("Exhausted ReadBudget must return MaxFilesCap");
    assert_eq!(max_files_err.code, SkipCode::MaxFilesCap);
    assert!(max_files_err.security_relevant);

    // 7. max_total_bytes_cap via ReadBudget boundary
    let mut full_bytes_budget = ReadBudget {
        files_read: 0,
        total_bytes_read: fs_safe::MAX_TOTAL_BYTES,
    };
    let max_bytes_err =
        fs_safe::safe_read_utf8(&p_ac.join("AGENTS.md"), "AGENTS.md", &mut full_bytes_budget)
            .expect_err("Exhausted byte ReadBudget must return MaxTotalBytesCap");
    assert_eq!(max_bytes_err.code, SkipCode::MaxTotalBytesCap);
    assert!(max_bytes_err.security_relevant);

    // 8. json_items_cap (> 100,000 items in target JSON)
    let p_jitems = tmp.join("p-jitems");
    fs::create_dir_all(p_jitems.join(".agents")).unwrap();
    fs::write(p_jitems.join("AGENTS.md"), "# Clean\n").unwrap();
    let mut big_arr = String::with_capacity(210_000);
    big_arr.push_str(r#"{"mcpServers":{"s":{"command":"node","args":["#);
    for i in 0..100_005 {
        if i > 0 {
            big_arr.push(',');
        }
        big_arr.push('1');
    }
    big_arr.push_str("]}}}");
    fs::write(p_jitems.join(".agents/mcp_config.json"), big_arr).unwrap();
    check_skip(&p_jitems, "json_items_cap");

    // 9. non_regular_file (directory where regular file AGENTS.md is expected)
    let p_nonreg = tmp.join("p-nonreg");
    fs::create_dir_all(p_nonreg.join(".agents")).unwrap();
    fs::create_dir_all(p_nonreg.join("AGENTS.md")).unwrap();
    fs::write(
        p_nonreg.join(".agents/mcp_config.json"),
        r#"{"mcpServers":{}}"#,
    )
    .unwrap();
    check_skip(&p_nonreg, "non_regular_file");

    // 10. Non-security SkipCode coverage: mcp_disabled_by_flag, shell_wrapper_hook, external_import_disallowed
    let p_nonsec = tmp.join("p-nonsec");
    fs::create_dir_all(p_nonsec.join(".agents")).unwrap();
    fs::write(p_nonsec.join("AGENTS.md"), "@[ext](../outside.md)\n").unwrap();
    fs::write(
        p_nonsec.join(".agents/hooks.json"),
        r#"{"PreToolUse":[{"command":"bash -c \"echo ok\""}]}"#,
    )
    .unwrap();
    let (ec_ns, out_ns) = run_check(&p_nonsec, "antigravity", "project", &["--no-mcp"]);
    assert_eq!(
        ec_ns, 0,
        "Non-security skips must not fail default warn check: {out_ns}"
    );
    let ns_doc = parse_json(&out_ns, JsonMode::Strict).unwrap();
    let ns_codes: Vec<&str> = ns_doc.as_object().unwrap()["skips"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_object().unwrap()["code"].as_str())
        .collect();
    for expected in [
        "mcp_disabled_by_flag",
        "shell_wrapper_hook",
        "external_import_disallowed",
    ] {
        assert!(
            ns_codes.contains(&expected),
            "Expected non-security skip '{expected}' in {ns_codes:?}"
        );
    }

    // 11. unreadable_file (missing target passed directly to safe_read_utf8)
    let mut b_unread = ReadBudget::new();
    let unread_err = fs_safe::safe_read_utf8(
        &p_nonsec.join("does-not-exist-unreadable.md"),
        "does-not-exist-unreadable.md",
        &mut b_unread,
    )
    .expect_err("Missing file must return UnreadableFile");
    assert_eq!(unread_err.code, SkipCode::UnreadableFile);
    assert!(unread_err.security_relevant);

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn symlink_skipped_unix_check() {
    let tmp = temp_dir("sym-unix");
    let p_sym = tmp.join("p-sym");
    let sym_target = tmp.join("sym-target");
    fs::create_dir_all(p_sym.join(".agents/skills")).unwrap();
    fs::create_dir_all(&sym_target).unwrap();
    fs::write(p_sym.join("AGENTS.md"), "# Clean\n").unwrap();
    let link_path = p_sym.join(".agents/skills/linked");
    std::os::unix::fs::symlink(&sym_target, &link_path).unwrap();
    let (ec, out) = run_check(&p_sym, "antigravity", "project", &[]);
    assert_eq!(ec, 1);
    let doc = parse_json(&out, JsonMode::Strict).unwrap();
    let skips = doc.as_object().unwrap()["skips"].as_array().unwrap();
    assert!(skips.iter().any(|s| {
        let so = s.as_object().unwrap();
        so["code"].as_str() == Some("symlink_skipped")
            && so["securityRelevant"].as_bool() == Some(true)
    }));
    let _ = fs::remove_dir_all(&tmp);
}
