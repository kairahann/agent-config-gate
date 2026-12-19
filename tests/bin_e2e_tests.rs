#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use acg::parse::json::{parse_json, JsonMode};

static BIN_SEQ: AtomicUsize = AtomicUsize::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = BIN_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("acg-bin-e2e-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn acg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_acg")
}

#[cfg(any(windows, unix))]
#[test]
fn user_root_policy_is_consistent_across_scopes_and_runtimes() {
    let tmp = temp_dir("root-policy");
    // Claude's effective memory walk can go past .git; keep every ancestor
    // it can visit inside this fixture, even when no --root is supplied.
    let project = (0..=acg::fs_safe::MAX_DEPTH).fold(tmp.clone(), |dir, _| dir.join("p"));
    let home = tmp.join("home");
    let regular = tmp.join("regular");
    fs::create_dir_all(project.join(".git")).unwrap();
    fs::create_dir_all(&regular).unwrap();
    fs::write(regular.join("AGENTS.md"), "# Local conventions\n").unwrap();
    let roots = [
        ("antigravity", ".gemini/config"),
        ("claude", ".claude"),
        ("opencode", ".config/opencode"),
    ];
    for (_, rel) in roots {
        let link = home.join(rel.split('/').collect::<PathBuf>());
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        #[cfg(windows)]
        let junction = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&regular)
            .output()
            .unwrap();
        #[cfg(windows)]
        assert!(junction.status.success(), "{junction:?}");
    }
    for (runtime, rel) in roots {
        for scope in ["user", "effective"] {
            for root in [None, Some(home.join(rel)), Some(regular.clone())] {
                let mut cmd = Command::new(acg_bin());
                cmd.current_dir(&project)
                    .env("HOME", &home)
                    .env("USERPROFILE", &home)
                    .args([
                        "check",
                        "--runtime",
                        runtime,
                        "--scope",
                        scope,
                        "--format",
                        "json",
                        "--no-path-probe",
                    ]);
                if let Some(path) = &root {
                    cmd.arg("--root").arg(path);
                }
                let out = cmd.output().unwrap();
                let linked = root.as_ref() != Some(&regular);
                assert_eq!(
                    out.status.code(),
                    Some(i32::from(linked)),
                    "{runtime} {scope} {rel}"
                );
                let report =
                    parse_json(std::str::from_utf8(&out.stdout).unwrap(), JsonMode::Strict)
                        .unwrap();
                let obj = report.as_object().unwrap();
                let skips = obj["skips"].as_array().unwrap();
                assert_eq!(
                    skips.len(),
                    if root.is_none() {
                        3
                    } else {
                        usize::from(linked)
                    }
                );
                assert!(skips.iter().all(|s| {
                    let skip = s.as_object().unwrap();
                    skip["code"].as_str() == Some("symlink_skipped")
                        && skip["securityRelevant"].as_bool() == Some(true)
                }));
                if linked {
                    assert_eq!(
                        obj["budget"].as_object().unwrap()["rawFileBytes"].as_u64(),
                        Some(0)
                    );
                }
            }
        }
    }
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn bounded_reports_preserve_decisions_and_reject_partial_baselines() {
    let tmp = temp_dir("report-budget");
    let project = tmp.join("project");
    fs::create_dir(&project).unwrap();
    let snapshot = tmp.join("report.json");
    let run = |mode: &str, format: &str, extra: &[&str]| {
        Command::new(acg_bin())
            .current_dir(&project)
            .args([
                mode,
                "--scope",
                "project",
                "--no-path-probe",
                "--format",
                format,
            ])
            .args(extra)
            .output()
            .unwrap()
    };
    let file = project.join("AGENTS.md");
    let line = "A short, repeatable style rule.\n";
    fs::write(&file, line.repeat(650)).unwrap();
    let json = run("check", "json", &["--save", snapshot.to_str().unwrap()]);
    assert_eq!(json.status.code(), Some(0));
    assert_eq!(json.stdout, fs::read(&snapshot).unwrap());
    let parsed = parse_json(std::str::from_utf8(&json.stdout).unwrap(), JsonMode::Strict).unwrap();
    let obj = parsed.as_object().unwrap();
    assert_eq!(obj["findings"].as_array().unwrap().len(), 500);
    assert_eq!(obj["completeness"].as_str(), Some("incomplete"));
    assert_eq!(
        obj["reportTruncated"].as_object().unwrap()["omittedFindings"].as_u64(),
        Some(150)
    );
    assert_eq!(
        obj["budget"].as_object().unwrap()["estTotalSaveBytes"].as_u64(),
        Some((line.trim_end().len() * 649) as u64)
    );
    assert_eq!(
        run("check", "json", &["--fail-on", "warn"]).status.code(),
        Some(1)
    );
    let cmp = run("scan", "json", &["--compare", snapshot.to_str().unwrap()]);
    assert_eq!(cmp.status.code(), Some(2));
    assert!(String::from_utf8(cmp.stdout)
        .unwrap()
        .contains("compare_truncated"));
    fs::write(&file, line.repeat(950)).unwrap();
    for format in ["pretty", "markdown", "json", "sarif"] {
        let result = run("check", format, &[]);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.len() <= 2_000_000);
        let text = std::str::from_utf8(&result.stdout).unwrap();
        assert!(
            text.contains("reportTruncated") && text.contains("R12a"),
            "{format}"
        );
        if matches!(format, "json" | "sarif") {
            parse_json(text, JsonMode::Strict).unwrap();
        }
    }
    fs::write(file, line.repeat(500)).unwrap();
    let full = run("check", "json", &[]);
    assert_eq!(full.status.code(), Some(0));
    assert!(!String::from_utf8(full.stdout)
        .unwrap()
        .contains("reportTruncated"));
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn native_pre_commit_checks_unstaged_project_changes() {
    let project = temp_dir("hook space");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&project)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .env("ACG_BIN", acg_bin())
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    assert_eq!(git(&["init", "-q"]).0, Some(0));
    let hooks = project.join("hooks");
    fs::create_dir(&hooks).unwrap();
    fs::copy("examples/git-hooks/pre-commit", hooks.join("pre-commit")).unwrap();
    let rule = project.join(".agents/rules/coding-style.md");
    fs::create_dir_all(rule.parent().unwrap()).unwrap();
    let copy_rule = |case: &str| {
        fs::copy(
            format!("examples/demo/{case}/.agents/rules/coding-style.md"),
            &rule,
        )
        .unwrap();
    };
    let run = || git(&["-c", "core.hooksPath=hooks", "hook", "run", "pre-commit"]);
    copy_rule("after");
    assert_eq!(git(&["add", ".agents"]).0, Some(0));
    assert_eq!(run().0, Some(0));
    copy_rule("before");
    let (code, report) = run();
    assert_eq!(code, Some(1), "{report}");
    assert!(report.contains("R08a"), "{report}");
    fs::remove_dir_all(project).unwrap();
}

#[test]
fn all_skipped_exit_and_completed_report_are_distinct() {
    let project = temp_dir("all-skipped");
    fs::write(project.join("AGENTS.md"), [0xff]).unwrap();
    for policy in ["ignore", "warn", "fail"] {
        for (extra, code, marker) in [
            (None, 2, "all_inputs_skipped"),
            (Some("--allow-empty"), 1, "invalid_utf8"),
        ] {
            let out = Command::new(acg_bin())
                .current_dir(&project)
                .args([
                    "check",
                    "--no-path-probe",
                    "--format",
                    "json",
                    "--skip-policy",
                    policy,
                ])
                .args(extra)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(code), "{policy} {extra:?}");
            assert!(String::from_utf8(out.stdout).unwrap().contains(marker));
        }
    }
    fs::remove_dir_all(project).unwrap();
}

#[test]
fn bin_e2e_help_version_scan_check_and_redacted_error_envelope() {
    // 1. --version and --help exit 0
    let ver = Command::new(acg_bin()).arg("--version").output().unwrap();
    assert_eq!(ver.status.code(), Some(0));
    let ver_out = String::from_utf8(ver.stdout).unwrap();
    assert_eq!(ver_out.trim(), format!("acg {}", env!("CARGO_PKG_VERSION")));

    let help = Command::new(acg_bin()).arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    let help_out = String::from_utf8(help.stdout).unwrap();
    assert!(help_out.contains("Usage:") && help_out.contains("acg check"));

    for sub_help in [
        &["scan", "--help"][..],
        &["scan", "-h"][..],
        &["check", "--help"][..],
    ] {
        let out = Command::new(acg_bin()).args(sub_help).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "Expected exit 0 for {sub_help:?}"
        );
        let s = String::from_utf8(out.stdout).unwrap();
        assert!(s.contains("Usage:") && s.contains("acg check"));
    }

    // 2. Clean project scan across all 4 formats + check exit 0
    let tmp = temp_dir("clean");
    let proj = tmp.join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("AGENTS.md"), "# Clean\nKeep changes focused.\n").unwrap();

    for fmt in ["json", "sarif", "markdown", "pretty"] {
        let out = Command::new(acg_bin())
            .args([
                "scan",
                "--scope",
                "project",
                "--project",
                proj.to_str().unwrap(),
                "--format",
                fmt,
                "--no-path-probe",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "scan --format {fmt} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.is_empty());
        if fmt == "json" {
            let doc = parse_json(&stdout, JsonMode::Strict).unwrap();
            assert_eq!(
                doc.as_object().unwrap()["schemaVersion"].as_str(),
                Some("1.0")
            );
            assert_eq!(
                doc.as_object().unwrap()["toolVersion"].as_str(),
                Some(env!("CARGO_PKG_VERSION"))
            );
        }
    }

    let chk_ok = Command::new(acg_bin())
        .args([
            "check",
            "--scope",
            "project",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ])
        .output()
        .unwrap();
    assert_eq!(chk_ok.status.code(), Some(0));

    // 3. Secret fails check with exit 1 and redacted JSON
    let tok = concat!("ghp_", "BinE2eCanarySecret0123456789abcdefghij");
    fs::write(proj.join("AGENTS.md"), format!("Token: {tok}\n")).unwrap();
    let chk_fail = Command::new(acg_bin())
        .args([
            "check",
            "--scope",
            "project",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ])
        .output()
        .unwrap();
    assert_eq!(chk_fail.status.code(), Some(1));
    let fail_out = String::from_utf8(chk_fail.stdout).unwrap();
    assert!(
        !fail_out.contains(tok),
        "Secret leaked in binary JSON output"
    );

    // 4. Invalid flag value with --format json returns exit 2 JSON envelope and does NOT echo raw value
    let bad_secret_val = "hunter2_invalid_enum_secret";
    let bad_flag = Command::new(acg_bin())
        .args(["scan", "--scope", bad_secret_val, "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(2));
    let err_out = String::from_utf8(bad_flag.stdout).unwrap();
    assert!(
        !err_out.contains(bad_secret_val),
        "Invalid enum value echoed in CLI error JSON: {err_out}"
    );
    let err_doc = parse_json(&err_out, JsonMode::Strict).unwrap();
    assert_eq!(
        err_doc.as_object().unwrap()["error"].as_object().unwrap()["code"].as_str(),
        Some("invalid_flag_value")
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn bin_e2e_relative_project_root_and_multihop_includes() {
    let tmp = temp_dir("rel-paths");
    let proj = tmp.join("sub_proj");
    fs::create_dir_all(proj.join("inc")).unwrap();
    fs::create_dir_all(proj.join(".agents/rules")).unwrap();
    let tok = concat!("ghp_", "RelPathE2eSecret0123456789abcdefghijkl");
    fs::write(proj.join("CLAUDE.md"), "# Rules\nSee @./inc/hop1.md\n").unwrap();
    fs::write(proj.join("inc/hop1.md"), "Next: @./hop2.md\n").unwrap();
    fs::write(proj.join("inc/hop2.md"), format!("Token={tok}\n")).unwrap();

    // 1. `--project .` must resolve multi-hop includes, catch secret (exit 1), and never leak host paths.
    let dot = Command::new(acg_bin())
        .current_dir(&proj)
        .args([
            "check",
            "--project",
            ".",
            "--scope",
            "project",
            "--format",
            "json",
            "--no-path-probe",
        ])
        .output()
        .unwrap();
    assert_eq!(
        dot.status.code(),
        Some(1),
        "`--project .` must catch included secret: {}",
        String::from_utf8_lossy(&dot.stdout)
    );
    let dot_out = String::from_utf8(dot.stdout).unwrap();
    assert!(dot_out.contains("R09a"), "Expected R09a: {dot_out}");
    assert!(
        dot_out.contains("inc/hop2.md"),
        "Expected clean relative path: {dot_out}"
    );
    assert!(!dot_out.contains(tok), "Secret leaked in output");
    assert!(
        !dot_out.contains("external_import_disallowed"),
        "Relative `--project .` must not emit external_import_disallowed: {dot_out}"
    );

    // 2. Relative subdirectory `--project sub_proj` with 2-hop cycle must keep clean relative paths.
    let cyc = tmp.join("cyc_proj");
    fs::create_dir_all(cyc.join(".agents/rules")).unwrap();
    fs::write(
        cyc.join(".agents/rules/a.md"),
        "---\ntrigger: always_on\n---\n@[b](b.md)\n",
    )
    .unwrap();
    fs::write(
        cyc.join(".agents/rules/b.md"),
        "---\ntrigger: always_on\n---\n@[a](a.md)\n",
    )
    .unwrap();
    let rel_cyc = Command::new(acg_bin())
        .current_dir(&tmp)
        .args([
            "check",
            "--project",
            "cyc_proj",
            "--scope",
            "project",
            "--format",
            "json",
            "--no-path-probe",
        ])
        .output()
        .unwrap();
    assert_eq!(rel_cyc.status.code(), Some(1));
    let cyc_out = String::from_utf8(rel_cyc.stdout).unwrap();
    assert!(
        cyc_out.contains("R10"),
        "Expected R10 cycle finding: {cyc_out}"
    );
    assert!(
        !cyc_out.contains("external_import_disallowed"),
        "2-hop relative cycle must not emit external_import_disallowed: {cyc_out}"
    );

    // 3. Relative `--root .` under `--scope user` must also scan included files.
    let uroot = tmp.join("uroot");
    fs::create_dir_all(uroot.join("inc")).unwrap();
    fs::write(uroot.join("CLAUDE.md"), "# User\n@./inc/u.md\n").unwrap();
    fs::write(uroot.join("inc/u.md"), format!("Secret={tok}\n")).unwrap();
    let rel_root = Command::new(acg_bin())
        .current_dir(&uroot)
        .args([
            "check",
            "--runtime",
            "claude",
            "--scope",
            "user",
            "--root",
            ".",
            "--format",
            "json",
            "--no-path-probe",
        ])
        .output()
        .unwrap();
    assert_eq!(
        rel_root.status.code(),
        Some(1),
        "Relative `--root .` must catch included secret: {}",
        String::from_utf8_lossy(&rel_root.stdout)
    );
    let root_out = String::from_utf8(rel_root.stdout).unwrap();
    assert!(
        root_out.contains("R09a"),
        "Expected R09a under --root .: {root_out}"
    );
    assert!(!root_out.contains(tok), "Secret leaked in --root . output");

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(any(windows, unix))]
#[test]
fn claude_state_metadata_is_exempt_but_real_credentials_still_fail() {
    let tmp = temp_dir("claude-state-metadata");
    let home = tmp.join("home");
    // Claude's effective project walk can pass .git; keep every visited ancestor inside tmp.
    let proj = (0..=acg::fs_safe::MAX_DEPTH).fold(tmp.clone(), |dir, _| dir.join("p"));
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(proj.join(".git")).unwrap();
    fs::write(
        proj.join("CLAUDE.md"),
        "# Clean project\nFollow the project rules.\n",
    )
    .unwrap();
    fs::write(
        home.join(".claude.json"),
        r#"{"numStartups":5,"impressionKey":"ab","claudeCodeFirstTokenDate":"2026-12-01T10:20:30.000Z","mcpServers":{}}"#,
    )
    .unwrap();

    let run = |home: &std::path::Path, proj: &std::path::Path, runtime: &str, scope: &str| {
        Command::new(acg_bin())
            .current_dir(proj)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .args([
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
            ])
            .output()
            .unwrap()
    };

    for runtime in ["claude", "opencode", "antigravity"] {
        for scope in ["user", "effective"] {
            let clean = run(&home, &proj, runtime, scope);
            let clean_stdout = String::from_utf8(clean.stdout).unwrap();
            assert_eq!(
                clean.status.code(),
                Some(0),
                "{runtime}/{scope} metadata-only ~/.claude.json must pass: {clean_stdout}"
            );
            let clean_report = parse_json(&clean_stdout, JsonMode::Strict).unwrap();
            let clean_obj = clean_report.as_object().unwrap();
            assert_eq!(
                clean_obj["completeness"].as_str(),
                Some("complete"),
                "{runtime}/{scope}: {clean_stdout}"
            );
            assert!(
                clean_obj["findings"].as_array().unwrap().is_empty(),
                "{runtime}/{scope}: {clean_stdout}"
            );
            assert!(
                clean_obj["skips"].as_array().unwrap().is_empty(),
                "{runtime}/{scope}: {clean_stdout}"
            );
        }
    }

    let canary = "CANARY_CLAUDE_STATE_PRIMARY_KEY_1234567890";
    fs::write(
        home.join(".claude.json"),
        format!(
            r#"{{"numStartups":5,"impressionKey":"ab","claudeCodeFirstTokenDate":"2026-12-01T10:20:30.000Z","primaryApiKey":"{canary}","mcpServers":{{}}}}"#
        ),
    )
    .unwrap();
    let dirty = run(&home, &proj, "claude", "effective");
    assert_eq!(
        dirty.status.code(),
        Some(1),
        "Real credential field in ~/.claude.json must still fail: {}",
        String::from_utf8_lossy(&dirty.stdout)
    );
    let dirty_out = String::from_utf8(dirty.stdout).unwrap();
    assert!(
        !dirty_out.contains(canary),
        "Detected ~/.claude.json credential leaked in output"
    );
    let dirty_report = parse_json(&dirty_out, JsonMode::Strict).unwrap();
    let dirty_obj = dirty_report.as_object().unwrap();
    let findings = dirty_obj["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "Expected exactly one R09b for primaryApiKey: {dirty_out}"
    );
    let finding = findings[0].as_object().unwrap();
    assert_eq!(finding["ruleId"].as_str(), Some("R09b"));
    let message = finding["message"].as_str().unwrap();
    assert!(
        message.contains("primaryApiKey"),
        "Expected primaryApiKey finding: {message}"
    );
    assert!(
        !findings.iter().any(|f| {
            let m = f.as_object().unwrap()["message"].as_str().unwrap_or("");
            m.contains("impressionKey") || m.contains("claudeCodeFirstTokenDate")
        }),
        "Claude metadata keys must not be reported: {dirty_out}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(any(windows, unix))]
#[test]
fn empty_user_json_configs_do_not_emit_malformed_skips() {
    let tmp = temp_dir("empty-user-json");
    let home = tmp.join("home");
    let proj = (0..=acg::fs_safe::MAX_DEPTH).fold(tmp.clone(), |dir, _| dir.join("p"));
    fs::create_dir_all(home.join(".gemini/config")).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(home.join(".config/opencode")).unwrap();
    fs::create_dir_all(proj.join(".git")).unwrap();
    fs::write(proj.join("CLAUDE.md"), "# Clean project\n").unwrap();
    fs::write(home.join(".gemini/config/mcp_config.json"), "").unwrap();
    fs::write(home.join(".claude/settings.json"), "").unwrap();
    fs::write(home.join(".config/opencode/opencode.json"), " \n\t ").unwrap();

    let run = |runtime: &str, scope: &str| {
        Command::new(acg_bin())
            .current_dir(&proj)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .args([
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
            ])
            .output()
            .unwrap()
    };

    for runtime in ["antigravity", "claude", "opencode"] {
        for scope in ["user", "effective"] {
            let out = run(runtime, scope);
            let stdout = String::from_utf8(out.stdout).unwrap();
            assert_eq!(
                out.status.code(),
                Some(0),
                "{runtime}/{scope} empty user JSON must not fail closed: {stdout}"
            );
            let report = parse_json(&stdout, JsonMode::Strict).unwrap();
            let obj = report.as_object().unwrap();
            assert_eq!(
                obj["completeness"].as_str(),
                Some("complete"),
                "{runtime}/{scope}: {stdout}"
            );
            assert!(
                obj["findings"].as_array().unwrap().is_empty(),
                "{runtime}/{scope}: {stdout}"
            );
            assert!(
                obj["skips"].as_array().unwrap().is_empty(),
                "{runtime}/{scope} empty user JSON must not emit skips: {stdout}"
            );
        }
    }

    // Non-empty malformed JSON must remain fail-closed.
    fs::write(home.join(".claude/settings.json"), "{ \"bad\": }").unwrap();
    let bad = run("claude", "user");
    let bad_out = String::from_utf8(bad.stdout).unwrap();
    assert_eq!(
        bad.status.code(),
        Some(1),
        "Malformed non-empty settings.json must still fail closed: {bad_out}"
    );
    let bad_report = parse_json(&bad_out, JsonMode::Strict).unwrap();
    let bad_obj = bad_report.as_object().unwrap();
    assert!(bad_obj["skips"].as_array().unwrap().iter().any(|s| {
        let so = s.as_object().unwrap();
        so["code"].as_str() == Some("malformed_target_json")
            && so["securityRelevant"].as_bool() == Some(true)
    }));

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(any(windows, unix))]
#[test]
fn opencode_global_agents_and_claude_fallback_are_modeled() {
    let tmp = temp_dir("opencode-global-rules");
    let home = tmp.join("home");
    let proj = tmp.join("proj");
    fs::create_dir_all(home.join(".config/opencode")).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(&proj).unwrap();
    let fallback = "# Claude fallback global\nUse concise answers.\n";
    let global_agents = "# OpenCode global\nPrefer small patches.\n";
    let project_agents = "# Project rules\nRun tests before merge.\n";
    fs::write(proj.join("AGENTS.md"), project_agents).unwrap();
    fs::write(home.join(".claude/CLAUDE.md"), fallback).unwrap();

    let run = |extra: &[&str]| {
        let mut cmd = Command::new(acg_bin());
        cmd.current_dir(&proj)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .args([
                "scan",
                "--runtime",
                "opencode",
                "--scope",
                "effective",
                "--project",
                proj.to_str().unwrap(),
                "--format",
                "json",
                "--no-path-probe",
            ]);
        cmd.args(extra);
        cmd.output().unwrap()
    };

    let fallback_out = run(&[]);
    let fallback_stdout = String::from_utf8(fallback_out.stdout).unwrap();
    assert_eq!(
        fallback_out.status.code(),
        Some(0),
        "OpenCode fallback ~/.claude/CLAUDE.md scan failed: {fallback_stdout}"
    );
    let fallback_report = parse_json(&fallback_stdout, JsonMode::Strict).unwrap();
    let fallback_obj = fallback_report.as_object().unwrap();
    assert_eq!(
        fallback_obj["budget"].as_object().unwrap()["ruleBytes"].as_u64(),
        Some((fallback.len() + project_agents.len()) as u64),
        "OpenCode must model ~/.claude/CLAUDE.md fallback + project AGENTS.md: {fallback_stdout}"
    );

    fs::write(home.join(".config/opencode/AGENTS.md"), global_agents).unwrap();
    let global_out = run(&[]);
    let global_stdout = String::from_utf8(global_out.stdout).unwrap();
    assert_eq!(
        global_out.status.code(),
        Some(0),
        "OpenCode global ~/.config/opencode/AGENTS.md scan failed: {global_stdout}"
    );
    let global_report = parse_json(&global_stdout, JsonMode::Strict).unwrap();
    let global_obj = global_report.as_object().unwrap();
    assert_eq!(
        global_obj["budget"].as_object().unwrap()["ruleBytes"].as_u64(),
        Some((global_agents.len() + project_agents.len()) as u64),
        "Global ~/.config/opencode/AGENTS.md must replace ~/.claude/CLAUDE.md fallback: {global_stdout}"
    );

    // Hermetic --root must not read the host HOME fallback.
    let empty_root = tmp.join("empty-root");
    fs::create_dir_all(&empty_root).unwrap();
    let hermetic = run(&["--root", empty_root.to_str().unwrap()]);
    let hermetic_stdout = String::from_utf8(hermetic.stdout).unwrap();
    assert_eq!(hermetic.status.code(), Some(0), "{hermetic_stdout}");
    let hermetic_report = parse_json(&hermetic_stdout, JsonMode::Strict).unwrap();
    let hermetic_obj = hermetic_report.as_object().unwrap();
    assert_eq!(
        hermetic_obj["budget"].as_object().unwrap()["ruleBytes"].as_u64(),
        Some(project_agents.len() as u64),
        "Hermetic --root must not load host HOME global OpenCode rules: {hermetic_stdout}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(any(windows, unix))]
#[test]
fn claude_state_metadata_exemption_is_narrow() {
    let tmp = temp_dir("claude-state-narrow");
    let home = tmp.join("home");
    let proj = (0..=acg::fs_safe::MAX_DEPTH).fold(tmp.clone(), |dir, _| dir.join("p"));
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(proj.join(".git")).unwrap();
    fs::write(proj.join("CLAUDE.md"), "# Clean project\n").unwrap();

    let cases: &[(&str, &str, &str)] = &[
        (
            "nested_mcp_server_impressionKey",
            r#"{"mcpServers":{"impressionKey":{"command":"node","env":{"API_TOKEN":"CANARY_CLAUDE_MCP_ENV_NESTED_001"}}}}"#,
            "CANARY_CLAUDE_MCP_ENV_NESTED_001",
        ),
        (
            "nested_mcp_server_claudeCodeFirstTokenDate",
            r#"{"mcpServers":{"claudeCodeFirstTokenDate":{"command":"node","env":{"API_TOKEN":"CANARY_CLAUDE_MCP_ENV_NESTED_002"}}}}"#,
            "CANARY_CLAUDE_MCP_ENV_NESTED_002",
        ),
        (
            "nested_object_value",
            r#"{"impressionKey":{"nestedApiKey":"CANARY_CLAUDE_MIXED_CASE_OBJ_003"}}"#,
            "CANARY_CLAUDE_MIXED_CASE_OBJ_003",
        ),
        (
            "case_variant_top_level_key",
            r#"{"ImpressionKey":"CANARY_CLAUDE_MIXED_CASE_KEY_004"}"#,
            "CANARY_CLAUDE_MIXED_CASE_KEY_004",
        ),
    ];

    for (name, json, canary) in cases {
        fs::write(home.join(".claude.json"), json).unwrap();
        let out = Command::new(acg_bin())
            .current_dir(&proj)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .args([
                "check",
                "--runtime",
                "claude",
                "--scope",
                "effective",
                "--project",
                proj.to_str().unwrap(),
                "--format",
                "json",
                "--no-path-probe",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "case {name} must still fail closed: {stdout}"
        );
        assert!(
            !stdout.contains(canary),
            "case {name} leaked detected credential"
        );
        let report = parse_json(&stdout, JsonMode::Strict).unwrap();
        let obj = report.as_object().unwrap();
        assert!(
            obj["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| { f.as_object().unwrap()["ruleId"].as_str() == Some("R09b") }),
            "case {name} expected R09b finding: {stdout}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(any(windows, unix))]
#[test]
fn opencode_claude_fallback_skips_symlinked_claude_root() {
    let tmp = temp_dir("opencode-claude-symlink");
    let home = tmp.join("home");
    let proj = tmp.join("proj");
    fs::create_dir_all(home.join(".config/opencode")).unwrap();
    fs::create_dir_all(&proj).unwrap();
    let project_agents = "# Project rules\nRun tests before merge.\n";
    fs::write(proj.join("AGENTS.md"), project_agents).unwrap();

    let target = tmp.join("claude-target");
    fs::create_dir_all(&target).unwrap();
    let fallback = "# Claude fallback global\nUse concise answers.\n";
    fs::write(target.join("CLAUDE.md"), fallback).unwrap();
    let link = home.join(".claude");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).unwrap();
    #[cfg(windows)]
    {
        let junction = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(junction.status.success(), "{junction:?}");
    }

    let out = Command::new(acg_bin())
        .current_dir(&proj)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .args([
            "check",
            "--runtime",
            "opencode",
            "--scope",
            "effective",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "Symlinked ~/.claude root must remain a fail-closed symlink skip: {stdout}"
    );
    let report = parse_json(&stdout, JsonMode::Strict).unwrap();
    let obj = report.as_object().unwrap();
    assert_eq!(
        obj["budget"].as_object().unwrap()["ruleBytes"].as_u64(),
        Some(project_agents.len() as u64),
        "OpenCode must not read CLAUDE.md through a symlinked ~/.claude root: {stdout}"
    );
    assert!(
        obj["skips"].as_array().unwrap().iter().any(|s| {
            let so = s.as_object().unwrap();
            so["code"].as_str() == Some("symlink_skipped")
                && so["securityRelevant"].as_bool() == Some(true)
        }),
        "Expected security-relevant symlink_skipped: {stdout}"
    );

    let _ = fs::remove_dir_all(&tmp);
}
