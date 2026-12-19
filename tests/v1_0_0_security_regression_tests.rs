#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use acg::parse::json::{parse_json, JsonMode, JsonNode};

static TEST_SEQ: AtomicUsize = AtomicUsize::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "acg-v1-regression-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn acg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_acg")
}

fn run_check(home: &Path, proj: &Path, runtime: &str, scope: &str) -> (Option<i32>, String) {
    let out = Command::new(acg_bin())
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
        .unwrap();
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

fn r09b_findings(report: &JsonNode) -> Vec<(String, String)> {
    let obj = report.as_object().unwrap();
    obj["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| {
            let obj = f.as_object()?;
            if obj["ruleId"].as_str() != Some("R09b") {
                return None;
            }
            Some((
                obj["file"].as_str().unwrap_or("").to_string(),
                obj["message"].as_str().unwrap_or("").to_string(),
            ))
        })
        .collect()
}

#[cfg(any(windows, unix))]
#[test]
fn project_layer_empty_or_whitespace_json_fails_closed() {
    let tmp = temp_dir("project-empty-json");
    let home = tmp.join("home");
    let proj = (0..=acg::fs_safe::MAX_DEPTH).fold(tmp.clone(), |dir, _| dir.join("p"));
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(home.join(".config/opencode")).unwrap();
    fs::create_dir_all(home.join(".gemini/config")).unwrap();
    fs::create_dir_all(proj.join(".git")).unwrap();
    fs::create_dir_all(proj.join(".claude")).unwrap();
    fs::create_dir_all(proj.join(".agents")).unwrap();
    fs::create_dir_all(proj.join(".opencode")).unwrap();
    fs::write(proj.join("AGENTS.md"), "# Clean project rules.\n").unwrap();

    fs::write(proj.join(".claude/settings.json"), "  \n\t ").unwrap();
    fs::write(proj.join(".mcp.json"), "").unwrap();
    fs::write(proj.join(".agents/mcp_config.json"), " \n").unwrap();
    fs::write(proj.join(".opencode/opencode.json"), "   \n").unwrap();

    let runtime_files = [
        ("antigravity", vec![".agents/mcp_config.json"]),
        ("claude", vec![".claude/settings.json", ".mcp.json"]),
        ("opencode", vec![".opencode/opencode.json"]),
    ];
    for (runtime, expected_files) in &runtime_files {
        let (code, stdout) = run_check(&home, &proj, runtime, "project");
        assert_eq!(
            code,
            Some(1),
            "{runtime}: empty/whitespace project JSON must fail closed: {stdout}"
        );
        let report = parse_json(&stdout, JsonMode::Strict).unwrap();
        let obj = report.as_object().unwrap();
        for expected in expected_files {
            assert!(
                obj["skips"].as_array().unwrap().iter().any(|s| {
                    let so = s.as_object().unwrap();
                    so["code"].as_str() == Some("malformed_target_json")
                        && so["securityRelevant"].as_bool() == Some(true)
                        && so["file"].as_str() == Some(*expected)
                }),
                "{runtime}: expected security-relevant malformed_target_json skip for {expected}: {stdout}"
            );
        }
    }

    // Valid empty objects at the same paths remain clean.
    for path in [
        ".claude/settings.json",
        ".mcp.json",
        ".agents/mcp_config.json",
        ".opencode/opencode.json",
    ] {
        fs::write(proj.join(path), "{}").unwrap();
    }
    for (runtime, _) in &runtime_files {
        let (code, stdout) = run_check(&home, &proj, runtime, "project");
        assert_eq!(
            code,
            Some(0),
            "{runtime}: valid empty project JSON objects must stay clean: {stdout}"
        );
        let report = parse_json(&stdout, JsonMode::Strict).unwrap();
        let obj = report.as_object().unwrap();
        assert!(
            obj["skips"].as_array().unwrap().is_empty(),
            "{runtime}: valid empty project JSON must not emit skips: {stdout}"
        );
        assert!(
            obj["findings"].as_array().unwrap().is_empty(),
            "{runtime}: valid empty project JSON must not emit findings: {stdout}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(any(windows, unix))]
#[test]
fn project_imports_cannot_spoof_claude_state_metadata_exemption() {
    let tmp = temp_dir("claude-state-spoof");
    let home = tmp.join("home");
    let proj = (0..=acg::fs_safe::MAX_DEPTH).fold(tmp.clone(), |dir, _| dir.join("p"));
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(proj.join(".git")).unwrap();
    fs::create_dir_all(proj.join("user/claude-user")).unwrap();
    fs::create_dir_all(proj.join("claude-user")).unwrap();

    let files = [
        (".claude.json", "CANARY_CLAUDE_SPOOF_ROOT_001"),
        ("user/.claude.json", "CANARY_CLAUDE_SPOOF_USER_002"),
        (
            "claude-user/.claude.json",
            "CANARY_CLAUDE_SPOOF_CLAUDE_USER_003",
        ),
        (
            "user/claude-user/.claude.json",
            "CANARY_CLAUDE_SPOOF_USER_CLAUDE_USER_004",
        ),
    ];
    let mut imports = String::from("# Project rules\n");
    for (rel, canary) in files {
        fs::write(proj.join(rel), format!(r#"{{"impressionKey":"{canary}"}}"#)).unwrap();
        imports.push_str(&format!("@{rel}\n"));
    }
    fs::write(proj.join("CLAUDE.md"), imports).unwrap();

    for scope in ["project", "effective"] {
        let (code, stdout) = run_check(&home, &proj, "claude", scope);
        assert_eq!(
            code,
            Some(1),
            "claude/{scope}: project-layer .claude.json decoys must fail R09b: {stdout}"
        );
        for (_, canary) in files {
            assert!(
                !stdout.contains(canary),
                "claude/{scope}: detected canary leaked in output"
            );
        }
        let report = parse_json(&stdout, JsonMode::Strict).unwrap();
        let findings = r09b_findings(&report);
        for (rel, _) in files {
            assert!(
                findings
                    .iter()
                    .any(|(file, message)| { file == rel && message.contains("impressionKey") }),
                "claude/{scope}: expected R09b for spoofed {rel}: {stdout}"
            );
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(any(windows, unix))]
#[test]
fn opencode_user_instruction_cannot_spoof_claude_state_metadata() {
    let tmp = temp_dir("claude-state-impostor");
    let home = tmp.join("home");
    let proj = tmp.join("proj");
    fs::create_dir_all(home.join(".config/opencode")).unwrap();
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        home.join(".config/opencode/opencode.json"),
        r#"{"instructions":[".claude.json"]}"#,
    )
    .unwrap();
    fs::write(
        home.join(".config/opencode/.claude.json"),
        r#"{"impressionKey":"CANARY_OPENCODE_FAKE_CLAUDE_STATE_001"}"#,
    )
    .unwrap();

    let (code, stdout) = run_check(&home, &proj, "opencode", "user");
    assert_eq!(
        code,
        Some(1),
        "user OpenCode instruction impostor .claude.json must fail R09b: {stdout}"
    );
    assert!(
        !stdout.contains("CANARY_OPENCODE_FAKE_CLAUDE_STATE_001"),
        "impostor metadata canary leaked in output"
    );
    let report = parse_json(&stdout, JsonMode::Strict).unwrap();
    assert!(
        r09b_findings(&report)
            .iter()
            .any(|(_, message)| message.contains("impressionKey")),
        "Expected R09b for impostor impressionKey: {stdout}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn parse_json_config_public_two_argument_api_compiles_and_is_strict() {
    let parsed = acg::parse::json::parse_json_config(r#"{"a":1}"#, JsonMode::Strict).unwrap();
    assert!(parsed.as_object().unwrap().contains_key("a"));
    assert!(
        acg::parse::json::parse_json_config("  \n\t ", JsonMode::Strict).is_err(),
        "2-argument public parser must stay strict for empty input"
    );
    assert!(
        acg::parse::json::parse_json_config("{bad", JsonMode::Jsonc).is_err(),
        "2-argument public parser must reject malformed input"
    );
    let jsonc =
        acg::parse::json::parse_json_config("// note\n{\"a\":2}\n", JsonMode::Jsonc).unwrap();
    assert_eq!(jsonc.as_object().unwrap()["a"].as_u64(), Some(2));
}

#[test]
fn cli_help_uses_package_description() {
    let out = Command::new(acg_bin()).arg("--help").output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let first_line = stdout.lines().next().unwrap_or("");
    assert!(
        first_line.contains(env!("CARGO_PKG_DESCRIPTION")),
        "CLI help first line must contain the Cargo package description: {first_line}"
    );
}

#[cfg(any(windows, unix))]
#[test]
fn auto_runtime_marks_detected_but_unevaluated_profiles_incomplete() {
    let tmp = temp_dir("auto-mixed-profiles");
    let home = tmp.join("home");
    let proj = tmp.join("proj");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(proj.join(".agents/rules")).unwrap();
    fs::create_dir_all(proj.join(".opencode")).unwrap();
    fs::write(
        proj.join("CLAUDE.md"),
        "# Clean Claude project\nUse stable Rust.\n",
    )
    .unwrap();
    fs::write(
        proj.join(".agents/rules/bad.md"),
        "---\ntrigger: bogus\n---\n# Bad trigger rule\n",
    )
    .unwrap();

    let run = |project: &Path, runtime: &str, format: &str| -> (Option<i32>, String) {
        let out = Command::new(acg_bin())
            .current_dir(project)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .args([
                "check",
                "--runtime",
                runtime,
                "--scope",
                "project",
                "--project",
                project.to_str().unwrap(),
                "--format",
                format,
                "--no-path-probe",
            ])
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap())
    };

    let (code, stdout) = run(&proj, "auto", "json");
    assert_eq!(
        code,
        Some(0),
        "auto check still applies normal findings policy, not fail closed: {stdout}"
    );
    let report = parse_json(&stdout, JsonMode::Strict).unwrap();
    let obj = report.as_object().unwrap();
    assert_eq!(obj["runtime"].as_str(), Some("claude"));
    assert_eq!(obj["completeness"].as_str(), Some("incomplete"));
    let sources: Vec<&str> = obj["unmeasuredSources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .collect();
    assert!(
        sources.contains(&"unevaluated_profile:antigravity"),
        "{sources:?}"
    );
    assert!(
        sources.contains(&"unevaluated_profile:opencode"),
        "{sources:?}"
    );
    assert!(
        !sources
            .iter()
            .any(|s| s.contains("unevaluated_profile:claude")),
        "evaluated profile must not be listed as unevaluated: {sources:?}"
    );
    assert!(obj["findings"].as_array().unwrap().is_empty(), "{stdout}");
    assert!(obj["skips"].as_array().unwrap().is_empty(), "{stdout}");

    let (code, markdown) = run(&proj, "auto", "markdown");
    assert_eq!(code, Some(0), "{markdown}");
    assert!(markdown.contains("`incomplete`"), "{markdown}");
    assert!(
        markdown.contains(r"unevaluated\_profile:antigravity")
            && markdown.contains(r"unevaluated\_profile:opencode"),
        "{markdown}"
    );

    let (code, pretty) = run(&proj, "auto", "pretty");
    assert_eq!(code, Some(0), "{pretty}");
    assert!(pretty.contains("Completeness: incomplete"), "{pretty}");

    let (code, stdout) = run(&proj, "antigravity", "json");
    assert_eq!(
        code,
        Some(1),
        "explicit antigravity check must still catch the skipped profile error: {stdout}"
    );
    assert!(stdout.contains("R08a"), "{stdout}");

    let (code, stdout) = run(&proj, "claude", "json");
    assert_eq!(code, Some(0), "{stdout}");
    let report = parse_json(&stdout, JsonMode::Strict).unwrap();
    let obj = report.as_object().unwrap();
    assert_eq!(obj["completeness"].as_str(), Some("complete"));
    assert!(
        !stdout.contains("unevaluated_profile:"),
        "explicit runtime must not add auto unevaluated markers: {stdout}"
    );

    let single = tmp.join("single");
    fs::create_dir_all(&single).unwrap();
    fs::write(single.join("CLAUDE.md"), "# Clean single profile\n").unwrap();
    let (code, stdout) = run(&single, "auto", "json");
    assert_eq!(code, Some(0), "{stdout}");
    let report = parse_json(&stdout, JsonMode::Strict).unwrap();
    let obj = report.as_object().unwrap();
    assert_eq!(obj["runtime"].as_str(), Some("claude"));
    assert_eq!(obj["completeness"].as_str(), Some("complete"));
    assert!(
        !stdout.contains("unevaluated_profile:"),
        "single-profile auto must not emit unevaluated markers: {stdout}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

fn opencode_provider_config(plural: bool, base_url: Option<&str>, api_key: &str) -> String {
    let key = if plural { "providers" } else { "provider" };
    match base_url {
        Some(url) => format!(
            r#"{{"{key}":{{"local-proxy":{{"options":{{"baseURL":"{url}","apiKey":"{api_key}"}}}}}}}}"#
        ),
        None => format!(r#"{{"{key}":{{"local-proxy":{{"options":{{"apiKey":"{api_key}"}}}}}}}}"#),
    }
}

#[cfg(any(windows, unix))]
#[test]
fn opencode_local_api_key_exemption_is_scoped_and_case_insensitive() {
    let tmp = temp_dir("opencode-local-scope");
    let home = tmp.join("home");
    let proj = tmp.join("proj");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(proj.join(".opencode")).unwrap();
    fs::write(proj.join("AGENTS.md"), "# Clean OpenCode project\n").unwrap();
    let cfg = proj.join(".opencode/opencode.json");

    let cases: Vec<(&str, String, bool)> = vec![
        (
            "lowercase_local_localhost",
            opencode_provider_config(true, Some("http://localhost:11434/v1"), "local"),
            true,
        ),
        (
            "mixed_case_local_localhost",
            opencode_provider_config(true, Some("http://localhost:11434/v1"), "Local"),
            true,
        ),
        (
            "upper_case_local_localhost",
            opencode_provider_config(true, Some("http://localhost:11434/v1"), "LOCAL"),
            true,
        ),
        (
            "singular_provider_local_ip",
            opencode_provider_config(false, Some("http://127.0.0.1:11434/v1"), "Local"),
            true,
        ),
        (
            "ipv6_loopback_local",
            opencode_provider_config(true, Some("http://[::1]:11434/v1"), "local"),
            true,
        ),
        (
            "non_local_base_url_rejects_local",
            opencode_provider_config(true, Some("https://api.example.com/v1"), "local"),
            false,
        ),
        (
            "missing_base_url_rejects_local",
            opencode_provider_config(true, None, "local"),
            false,
        ),
        (
            "top_level_api_key_local_rejected",
            r#"{"apiKey":"local"}"#.to_string(),
            false,
        ),
        (
            "local_provider_headers_still_fail",
            r#"{"providers":{"local-proxy":{"options":{"baseURL":"http://localhost:11434/v1","headers":{"Authorization":"Bearer local"}}}}}"#.to_string(),
            false,
        ),
        (
            "lookalike_host_rejected",
            opencode_provider_config(true, Some("http://localhost.evil.com/v1"), "local"),
            false,
        ),
        (
            "malformed_port_rejected",
            opencode_provider_config(true, Some("http://localhost:abc/v1"), "local"),
            false,
        ),
        (
            "whitespace_authority_rejected",
            opencode_provider_config(true, Some("http://localhost evil.com/v1"), "local"),
            false,
        ),
        (
            "scalar_provider_url_secret_rejected",
            r#"{"provider":"https://user:supersecret@example.com"}"#.to_string(),
            false,
        ),
        (
            "provider_map_api_key_scalar_rejected",
            r#"{"provider":{"apiKey":"CANARY_R09B_PROVIDER_BYPASS_1234567890"}}"#.to_string(),
            false,
        ),
        (
            "providers_map_scalar_url_rejected",
            r#"{"providers":{"x":"https://user:CANARY_R09B_PROVIDER_URL_123456@example.com"}}"#
                .to_string(),
            false,
        ),
        (
            "provider_headers_scalar_rejected",
            r#"{"provider":{"headers":"Authorization: Bearer CANARY_R09B_PROVIDER_HEADER_123456"}}"#
                .to_string(),
            false,
        ),
        (
            "nested_provider_in_loopback_provider_rejected",
            r#"{"provider":{"x":{"options":{"baseURL":"http://localhost","apiKey":"local","provider":{"apiKey":"CANARY_R09B_NESTED_PROVIDER_123456"}}}}}"#.to_string(),
            false,
        ),
        (
            "padded_local_rejected",
            opencode_provider_config(true, Some("http://localhost:11434/v1"), " Local "),
            false,
        ),
        (
            "padded_local_no_leading_space_rejected",
            opencode_provider_config(true, Some("http://localhost:11434/v1"), "local "),
            false,
        ),
        (
            "provider_id_env_local_clean",
            r#"{"providers":{"env":{"options":{"baseURL":"http://localhost:11434/v1","apiKey":"local"}}}}"#.to_string(),
            true,
        ),
        (
            "provider_id_headers_local_clean",
            r#"{"provider":{"headers":{"options":{"baseURL":"http://127.0.0.1:8080","apiKey":"Local"}}}}"#.to_string(),
            true,
        ),
        (
            "slash_provider_id_local_clean",
            r#"{"providers":{"a/options":{"options":{"baseURL":"http://localhost","apiKey":"local"}}}}"#.to_string(),
            true,
        ),
        (
            "pointer_segment_collision_rejected",
            r#"{"provider":{"a":{"options":{"baseURL":"http://localhost","apiKey":"local"}},"a/options":{"apiKey":"local"}}}"#.to_string(),
            false,
        ),
        (
            "composite_existing_placeholder_clean",
            opencode_provider_config(true, Some("http://localhost:11434/v1"), "local-test"),
            true,
        ),
        (
            "provider_id_secret_subtree_checked",
            r#"{"providers":{"token":{"value":"CANARY_R09B_PROVIDER_ID_TOKEN_123456"}}}"#.to_string(),
            false,
        ),
        (
            "provider_id_api_key_subtree_checked",
            r#"{"providers":{"apiKey":{"foo":{"bar":"CANARY_R09B_PROVIDER_ID_APIKEY_123456"}}}}"#
                .to_string(),
            false,
        ),
        (
            "provider_id_secret_subtree_value_checked",
            r#"{"providers":{"secret":{"value":"CANARY_R09B_PROVIDER_ID_SECRET_123456"}}}"#
                .to_string(),
            false,
        ),
        (
            "provider_id_endpoint_subtree_checked",
            r#"{"providers":{"endpoint":{"foo":"CANARY_R09B_PROVIDER_ID_ENDPOINT_123456"}}}"#
                .to_string(),
            false,
        ),
        (
            "provider_id_env_nested_secret_checked",
            r#"{"providers":{"env":{"apiKey":{"v":"CANARY_R09B_PROVIDER_ENV_NESTED_123456"}}}}"#
                .to_string(),
            false,
        ),
        (
            "provider_id_headers_nested_secret_checked",
            r#"{"providers":{"headers":{"apiKey":{"v":"CANARY_R09B_PROVIDER_HEADERS_NESTED_123456"}}}}"#
                .to_string(),
            false,
        ),
        (
            "port_65536_rejected",
            opencode_provider_config(true, Some("http://localhost:65536/v1"), "local"),
            false,
        ),
        (
            "port_99999_rejected",
            opencode_provider_config(true, Some("http://localhost:99999/v1"), "local"),
            false,
        ),
        (
            "port_65535_clean",
            opencode_provider_config(true, Some("http://localhost:65535/v1"), "local"),
            true,
        ),
        (
            "padded_base_url_rejected",
            opencode_provider_config(true, Some("  http://localhost:11434/v1  "), "local"),
            false,
        ),
        (
            "nbsp_base_url_rejected",
            opencode_provider_config(true, Some("\u{00a0}http://localhost:11434/v1\u{00a0}"), "local"),
            false,
        ),
        (
            "userinfo_base_url_rejected",
            opencode_provider_config(true, Some("http://user:pass@localhost:11434/v1"), "local"),
            false,
        ),
        (
            "backslash_authority_rejected",
            r#"{"providers":{"p":{"options":{"baseURL":"http://evil.com\\@localhost","apiKey":"local"}}}}"#.to_string(),
            false,
        ),
        (
            "userinfo_host_spoof_rejected",
            opencode_provider_config(true, Some("http://localhost:11434@evil.com/v1"), "local"),
            false,
        ),
        (
            "settings_schema_local_clean",
            r#"{"providers":{"basalt-unbound":{"settings":{"baseURL":"http://127.0.0.1:8081/v1","apiKey":"local"}}}}"#.to_string(),
            true,
        ),
        (
            "settings_schema_mixed_case_clean",
            r#"{"providers":{"p":{"settings":{"baseURL":"http://localhost:8081/v1","apiKey":"Local"}}}}"#.to_string(),
            true,
        ),
        (
            "settings_schema_remote_base_url_rejects_local",
            r#"{"providers":{"p":{"settings":{"baseURL":"https://api.example.com/v1","apiKey":"local"}}}}"#.to_string(),
            false,
        ),
        (
            "settings_schema_real_key_rejected",
            r#"{"providers":{"p":{"settings":{"baseURL":"http://127.0.0.1:8081/v1","apiKey":"CANARY_R09B_SETTINGS_REAL_KEY_123456"}}}}"#.to_string(),
            false,
        ),
        (
            "settings_pointer_collision_rejected",
            r#"{"providers":{"a":{"settings":{"baseURL":"http://localhost","apiKey":"local"}},"a/settings":{"apiKey":"local"}}}"#.to_string(),
            false,
        ),
        (
            "settings_provider_id_env_local_clean",
            r#"{"providers":{"env":{"settings":{"baseURL":"http://localhost:8081","apiKey":"local"}}}}"#.to_string(),
            true,
        ),
        (
            "mixed_holder_no_cross_exemption",
            r#"{"providers":{"p":{"options":{"baseURL":"http://localhost"},"settings":{"apiKey":"local"}}}}"#.to_string(),
            false,
        ),
    ];

    for (name, json, expect_clean) in &cases {
        // Round-trip through the shared strict parser to keep fixtures valid JSON.
        parse_json(json, JsonMode::Strict)
            .unwrap_or_else(|e| panic!("case {name} fixture is not valid JSON: {e:?}"));
        fs::write(&cfg, json).unwrap();
        let (code, stdout) = run_check(&home, &proj, "opencode", "project");
        assert!(
            !stdout.contains("CANARY_R09B"),
            "case {name}: detected canary leaked in output"
        );
        assert!(
            !stdout.contains("supersecret"),
            "case {name}: detected URL password leaked in output"
        );
        let report = parse_json(&stdout, JsonMode::Strict).unwrap();
        let findings = r09b_findings(&report);
        if *expect_clean {
            assert_eq!(
                code,
                Some(0),
                "case {name}: local provider apiKey placeholder must stay clean: {stdout}"
            );
            assert!(
                findings.is_empty(),
                "case {name}: expected no R09b findings: {stdout}"
            );
        } else {
            assert_eq!(
                code,
                Some(1),
                "case {name}: non-local or non-apiKey local literal must fail R09b: {stdout}"
            );
            assert!(
                !findings.is_empty(),
                "case {name}: expected an R09b finding: {stdout}"
            );
        }
    }

    // User-layer OpenCode config uses the same local-provider rule and still
    // reports real apiKey credentials.
    fs::remove_file(&cfg).unwrap();
    let user_cfg = home.join(".config/opencode/opencode.json");
    fs::create_dir_all(user_cfg.parent().unwrap()).unwrap();
    fs::write(
        &user_cfg,
        opencode_provider_config(true, Some("http://localhost:11434/v1"), "Local"),
    )
    .unwrap();
    let (code, stdout) = run_check(&home, &proj, "opencode", "user");
    assert_eq!(
        code,
        Some(0),
        "user-layer local provider apiKey must stay clean: {stdout}"
    );
    assert!(
        r09b_findings(&parse_json(&stdout, JsonMode::Strict).unwrap()).is_empty(),
        "user-layer local provider apiKey must emit no R09b: {stdout}"
    );
    fs::write(
        &user_cfg,
        opencode_provider_config(
            true,
            Some("http://localhost:11434/v1"),
            "CANARY_R09B_USER_REAL_KEY_123456",
        ),
    )
    .unwrap();
    let (code, stdout) = run_check(&home, &proj, "opencode", "user");
    assert_eq!(
        code,
        Some(1),
        "user-layer real OpenCode apiKey must fail R09b: {stdout}"
    );
    assert!(
        !stdout.contains("CANARY_R09B_USER_REAL_KEY_123456"),
        "user-layer real apiKey leaked in output"
    );
    assert!(
        !r09b_findings(&parse_json(&stdout, JsonMode::Strict).unwrap()).is_empty(),
        "user-layer real OpenCode apiKey expected R09b: {stdout}"
    );
    fs::remove_file(&user_cfg).unwrap();

    // MCP env/header literals named "local" must stay fail-closed.
    fs::write(
        proj.join(".mcp.json"),
        r#"{"mcpServers":{"s":{"command":"node","env":{"DB_PASSWORD":"local"},"headers":{"Authorization":"Bearer local"}}}}"#,
    )
    .unwrap();
    let (code, stdout) = run_check(&home, &proj, "opencode", "project");
    assert_eq!(
        code,
        Some(1),
        "MCP env/header local literals must fail closed: {stdout}"
    );
    let report = parse_json(&stdout, JsonMode::Strict).unwrap();
    let findings = r09b_findings(&report);
    for field in ["DB_PASSWORD", "Authorization"] {
        assert!(
            findings.iter().any(|(_, message)| message.contains(field)),
            "Expected R09b for MCP {field}: {stdout}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}
