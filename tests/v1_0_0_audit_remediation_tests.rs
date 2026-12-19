#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use acg::parse::json::{parse_json, JsonMode, JsonNode};

static CASE_SEQ: AtomicUsize = AtomicUsize::new(0);

fn temp_case(label: &str) -> PathBuf {
    let seq = CASE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "acg-audit-rem-{}-{}-{seq}",
        label,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn acg_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_acg"))
}

fn run_acg(args: &[&str], home: Option<&Path>) -> (i32, String, String) {
    let mut cmd = Command::new(acg_bin());
    cmd.args(args);
    if let Some(h) = home {
        cmd.env("HOME", h).env("USERPROFILE", h);
    }
    let out = cmd.output().expect("run acg binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn parse_doc(raw: &str) -> JsonNode {
    parse_json(raw, JsonMode::Strict).expect("valid JSON output")
}

fn findings_of(doc: &JsonNode) -> &[JsonNode] {
    doc.as_object().unwrap()["findings"].as_array().unwrap()
}

fn count_rule(doc: &JsonNode, rule_id: &str) -> usize {
    findings_of(doc)
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some(rule_id))
        .count()
}

fn budget_u64(doc: &JsonNode, key: &str) -> u64 {
    doc.as_object().unwrap()["budget"].as_object().unwrap()[key]
        .as_u64()
        .unwrap()
}

fn synthetic_ghp_token() -> String {
    format!("{}{}", "ghp_", "TestSynth0123456789AbCdEfGhIjKlMnOpQ")
}

#[test]
fn r09b_config_env_header_mode_words_and_fail_closed_weak_values() {
    let tmp = temp_case("mode-words");

    // Clean cases: unambiguous auth/acquisition mode words + selector-key extras.
    let clean_cases: &[(&str, &str)] = &[
        (
            "env_map_modes",
            r#"{"mcpServers":{"s":{"command":"npx","env":{"AUTH_TYPE":"bearer","PASSWORD_MODE":"interactive","TOKEN_MODE":"oauth","AUTH_MODE":"default","TOKEN_SOURCE":"env","TOKEN_METHOD":"jwt"}}}}"#,
        ),
        (
            "env_map_selector_jwt",
            r#"{"mcpServers":{"s":{"command":"npx","env":{"AUTH_TYPE":"jwt"}}}}"#,
        ),
        (
            "env_array_modes",
            r#"{"mcpServers":{"s":{"command":"npx","env":["AUTH_TYPE=bearer","PASSWORD_MODE=interactive","TOKEN_MODE=oauth"]}}}"#,
        ),
        (
            "object_fields_modes",
            r#"{"mcpServers":{"s":{"command":"npx","authType":"bearer","passwordMode":"interactive","tokenMode":"oauth","auth":"oauth","password":"prompt"}}}"#,
        ),
        (
            "header_mode",
            r#"{"mcpServers":{"s":{"url":"https://api.example.com","headers":{"X-Auth-Mode":"bearer"}}}}"#,
        ),
    ];

    for (name, body) in clean_cases {
        let proj = tmp.join(format!("clean_{name}"));
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".mcp.json"), body).unwrap();
        let (ec, stdout, stderr) = run_acg(
            &[
                "check",
                "--project",
                proj.to_str().unwrap(),
                "--runtime",
                "claude",
                "--scope",
                "project",
                "--no-path-probe",
                "--format",
                "json",
            ],
            None,
        );
        let doc = parse_doc(&stdout);
        assert_eq!(
            ec, 0,
            "clean mode case '{name}' must exit 0 (stderr={stderr}): {stdout}"
        );
        assert_eq!(
            count_rule(&doc, "R09b"),
            0,
            "clean mode case '{name}' must emit 0 R09b findings: {stdout}"
        );
    }

    // Fail-closed cases: weak words on direct credential keys, Bearer payloads, oauth.client_secret, real secrets.
    let secret_canary = "LiveSecretToken991";
    let bad_cases: Vec<(&str, String)> = vec![
        (
            "env_map_db_password_default",
            r#"{"mcpServers":{"s":{"command":"npx","env":{"DB_PASSWORD":"default"}}}}"#.to_string(),
        ),
        (
            "env_map_db_password_system",
            r#"{"mcpServers":{"s":{"command":"npx","env":{"DB_PASSWORD":"system"}}}}"#.to_string(),
        ),
        (
            "env_map_api_key_default",
            r#"{"mcpServers":{"s":{"command":"npx","env":{"API_KEY":"default"}}}}"#.to_string(),
        ),
        (
            "env_map_auth_type_secret",
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"npx","env":{{"AUTH_TYPE":"{secret_canary}"}}}}}}}}"#
            ),
        ),
        (
            "env_array_db_password_default",
            r#"{"mcpServers":{"s":{"command":"npx","env":["DB_PASSWORD=default"]}}}"#.to_string(),
        ),
        (
            "header_authorization_bearer_default",
            r#"{"mcpServers":{"s":{"url":"https://api.example.com","headers":{"Authorization":"Bearer default"}}}}"#
                .to_string(),
        ),
        (
            "header_authorization_bearer_secret",
            format!(
                r#"{{"mcpServers":{{"s":{{"url":"https://api.example.com","headers":{{"Authorization":"Bearer {secret_canary}"}}}}}}}}"#
            ),
        ),
        (
            "oauth_client_secret_oauth",
            r#"{"oauth":{"client_secret":"oauth"}}"#.to_string(),
        ),
        (
            "oauth_client_secret_default",
            r#"{"oauth":{"client_secret":"default"}}"#.to_string(),
        ),
    ];

    for (name, body) in bad_cases {
        let proj = tmp.join(format!("bad_{name}"));
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".mcp.json"), &body).unwrap();
        let (ec, stdout, stderr) = run_acg(
            &[
                "check",
                "--project",
                proj.to_str().unwrap(),
                "--runtime",
                "claude",
                "--scope",
                "project",
                "--no-path-probe",
                "--format",
                "json",
            ],
            None,
        );
        let doc = parse_doc(&stdout);
        assert_eq!(
            ec, 1,
            "fail-closed case '{name}' must exit 1 (stderr={stderr}): {stdout}"
        );
        assert!(
            count_rule(&doc, "R09b") >= 1,
            "fail-closed case '{name}' must emit R09b: {stdout}"
        );
        assert!(
            !stdout.contains(secret_canary) && !stderr.contains(secret_canary),
            "canary leaked in case '{name}'"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r09b_url_userinfo_plain_usernames_and_token_like_values() {
    let tmp = temp_case("url-userinfo");

    // Clean plain usernames without colon and non-provider SSH transport usernames.
    let clean_cases: &[(&str, &str)] = &[
        (
            "https_git",
            r#"{"mcpServers":{"a":{"url":"https://git@github.com/org/repo.git"}}}"#,
        ),
        (
            "https_username",
            r#"{"mcpServers":{"b":{"url":"https://username@example.com/mcp"}}}"#,
        ),
        (
            "ssh_args_git",
            r#"{"mcpServers":{"c":{"command":"git","args":["ls-remote","ssh://git@github.com/org/repo.git"]}}}"#,
        ),
        (
            "postgres_user",
            r#"{"mcpServers":{"d":{"command":"npx","env":{"DATABASE_URL":"postgres://postgres@localhost:5432/app"}}}}"#,
        ),
        (
            "https_dotted_user",
            r#"{"mcpServers":{"e":{"url":"https://alice.smith@example.com/mcp"}}}"#,
        ),
    ];

    for (name, body) in clean_cases {
        let proj = tmp.join(format!("clean_{name}"));
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".mcp.json"), body).unwrap();
        let (ec, stdout, stderr) = run_acg(
            &[
                "check",
                "--project",
                proj.to_str().unwrap(),
                "--runtime",
                "claude",
                "--scope",
                "project",
                "--no-path-probe",
                "--format",
                "json",
            ],
            None,
        );
        let doc = parse_doc(&stdout);
        assert_eq!(
            ec, 0,
            "clean URL case '{name}' must exit 0 (stderr={stderr}): {stdout}"
        );
        assert_eq!(
            count_rule(&doc, "R09b"),
            0,
            "clean URL case '{name}' must emit 0 R09b findings: {stdout}"
        );
    }

    // Fail-closed token-like userinfo, empty-password colon userinfo, user:pass, protocol-relative, and provider token in SSH URL.
    let ghp = synthetic_ghp_token();
    let glpat = format!("{}{}", "glpat-", "abc123def456ghi789");
    let sentry_hex = "9f8e7d6c5b4a3210fedcba9876543210";
    let token_no_colon = "LiveApiToken991234";
    let proto_secret = "CANARYPROTO123";
    let basic_pass = "secretpass991";

    let bad_cases: Vec<(&str, String, &str, bool)> = vec![
        (
            "token_no_colon",
            format!(
                r#"{{"mcpServers":{{"s":{{"url":"https://{token_no_colon}@api.example.com/v1"}}}}}}"#
            ),
            token_no_colon,
            false,
        ),
        (
            "token_empty_pass",
            format!(
                r#"{{"mcpServers":{{"s":{{"url":"https://{token_no_colon}:@api.example.com/v1"}}}}}}"#
            ),
            token_no_colon,
            false,
        ),
        (
            "sentry_hex_dsn",
            format!(
                r#"{{"mcpServers":{{"s":{{"url":"https://{sentry_hex}@o123.ingest.sentry.io/1"}}}}}}"#
            ),
            sentry_hex,
            false,
        ),
        (
            "gitlab_pat_userinfo",
            format!(
                r#"{{"mcpServers":{{"s":{{"url":"https://{glpat}@gitlab.com/org/repo.git"}}}}}}"#
            ),
            &glpat,
            false,
        ),
        (
            "user_and_password",
            format!(
                r#"{{"mcpServers":{{"s":{{"url":"https://user:{basic_pass}@example.com/mcp"}}}}}}"#
            ),
            basic_pass,
            false,
        ),
        (
            "proto_relative_user_pass",
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"npx","env":{{"ENDPOINT":"//user:{proto_secret}@host.example/x"}}}}}}}}"#
            ),
            proto_secret,
            false,
        ),
        (
            "ssh_provider_token",
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"git","args":["clone","ssh://{ghp}@github.com/org/repo.git"]}}}}}}"#
            ),
            &ghp,
            true,
        ),
    ];

    for (name, body, canary, expect_r09a) in bad_cases {
        let proj = tmp.join(format!("bad_{name}"));
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".mcp.json"), &body).unwrap();
        let (ec, stdout, stderr) = run_acg(
            &[
                "check",
                "--project",
                proj.to_str().unwrap(),
                "--runtime",
                "claude",
                "--scope",
                "project",
                "--no-path-probe",
                "--format",
                "json",
            ],
            None,
        );
        let doc = parse_doc(&stdout);
        assert_eq!(
            ec, 1,
            "fail-closed URL case '{name}' must exit 1 (stderr={stderr}): {stdout}"
        );
        assert!(
            count_rule(&doc, "R09b") >= 1,
            "fail-closed URL case '{name}' must emit R09b: {stdout}"
        );
        if expect_r09a {
            assert!(
                count_rule(&doc, "R09a") >= 1,
                "SSH provider token case '{name}' must also emit R09a: {stdout}"
            );
        }
        assert!(
            !stdout.contains(canary) && !stderr.contains(canary),
            "canary leaked in URL case '{name}'"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn save_guard_protects_user_and_ancestor_configs_without_blocking_temp_or_home() {
    let tmp = temp_case("save-guard");
    let home = tmp.join("home");
    let temp_in_home = home.join("AppData").join("Local").join("Temp");
    let proj_in_home = home.join("repos").join("app");
    fs::create_dir_all(home.join(".gemini").join("config")).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(home.join(".config").join("opencode")).unwrap();
    fs::create_dir_all(&temp_in_home).unwrap();
    fs::create_dir_all(&proj_in_home).unwrap();

    fs::write(proj_in_home.join("AGENTS.md"), "# App\n").unwrap();
    let orig_gemini = "ORIG_GEMINI_MD\n";
    let orig_agents = "ORIG_AGENTS_MD\n";
    let orig_claude_json = "{\"orig\":true}\n";
    fs::write(home.join(".gemini").join("GEMINI.md"), orig_gemini).unwrap();
    fs::write(home.join(".gemini").join("AGENTS.md"), orig_agents).unwrap();
    fs::write(home.join(".claude.json"), orig_claude_json).unwrap();

    for (target, expected) in [
        (home.join(".gemini").join("GEMINI.md"), orig_gemini),
        (home.join(".gemini").join("AGENTS.md"), orig_agents),
        (home.join(".claude.json"), orig_claude_json),
    ] {
        let (ec, stdout, stderr) = run_acg(
            &[
                "scan",
                "--project",
                proj_in_home.to_str().unwrap(),
                "--scope",
                "effective",
                "--no-path-probe",
                "--format",
                "json",
                "--save",
                target.to_str().unwrap(),
            ],
            Some(&home),
        );
        assert_eq!(
            ec,
            2,
            "saving over user config {} must exit 2 (stdout={stdout}, stderr={stderr})",
            target.display()
        );
        assert!(
            stdout.contains("save_guard_protected_root"),
            "expected save_guard_protected_root for {}: {stdout}",
            target.display()
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), expected);
    }

    // Positive controls inside $HOME must still succeed.
    for ok_target in [
        temp_in_home.join("baseline.json"),
        home.join("baseline.json"),
    ] {
        let (ec, stdout, stderr) = run_acg(
            &[
                "scan",
                "--project",
                proj_in_home.to_str().unwrap(),
                "--scope",
                "effective",
                "--no-path-probe",
                "--format",
                "json",
                "--save",
                ok_target.to_str().unwrap(),
            ],
            Some(&home),
        );
        assert_eq!(
            ec,
            0,
            "valid save target {} must exit 0 (stdout={stdout}, stderr={stderr})",
            ok_target.display()
        );
        assert!(ok_target.exists());
    }

    // Git ancestor config file and dot-dir must be rejected; non-config ancestor baseline allowed.
    let repo = tmp.join("repo");
    let sub = repo.join("sub");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join(".claude")).unwrap();
    fs::create_dir_all(&sub).unwrap();
    let orig_repo_agents = "ORIG_REPO_AGENTS\n";
    fs::write(repo.join("AGENTS.md"), orig_repo_agents).unwrap();
    fs::write(sub.join("AGENTS.md"), "# Sub\n").unwrap();

    for blocked in [
        repo.join("AGENTS.md"),
        repo.join(".claude").join("snap.json"),
    ] {
        let (ec, stdout, stderr) = run_acg(
            &[
                "scan",
                "--project",
                sub.to_str().unwrap(),
                "--scope",
                "effective",
                "--no-path-probe",
                "--format",
                "json",
                "--save",
                blocked.to_str().unwrap(),
            ],
            Some(&home),
        );
        assert_eq!(
            ec,
            2,
            "saving over ancestor path {} must exit 2 (stdout={stdout}, stderr={stderr})",
            blocked.display()
        );
        assert!(
            stdout.contains("save_guard_protected_root"),
            "expected save_guard_protected_root for {}: {stdout}",
            blocked.display()
        );
    }
    assert_eq!(
        fs::read_to_string(repo.join("AGENTS.md")).unwrap(),
        orig_repo_agents
    );

    let repo_ok = repo.join("baseline.json");
    let (ec_repo_ok, stdout_repo_ok, stderr_repo_ok) = run_acg(
        &[
            "scan",
            "--project",
            sub.to_str().unwrap(),
            "--scope",
            "effective",
            "--no-path-probe",
            "--format",
            "json",
            "--save",
            repo_ok.to_str().unwrap(),
        ],
        Some(&home),
    );
    assert_eq!(
        ec_repo_ok, 0,
        "non-config git ancestor save must exit 0 (stdout={stdout_repo_ok}, stderr={stderr_repo_ok})"
    );
    assert!(repo_ok.exists());

    // Non-git Effective-scope ancestor file loaded during Claude scan must be protected.
    let nongit_parent = tmp.join("nongit_parent");
    let nongit_sub = nongit_parent.join("sub");
    fs::create_dir_all(&nongit_sub).unwrap();
    let orig_parent_agents = "ORIG_NONGIT_PARENT_AGENTS\n";
    fs::write(nongit_parent.join("AGENTS.md"), orig_parent_agents).unwrap();
    fs::write(nongit_sub.join("CLAUDE.md"), "# Sub Claude\n").unwrap();

    let (ec_ng, stdout_ng, stderr_ng) = run_acg(
        &[
            "scan",
            "--project",
            nongit_sub.to_str().unwrap(),
            "--runtime",
            "claude",
            "--scope",
            "effective",
            "--no-path-probe",
            "--format",
            "json",
            "--save",
            nongit_parent.join("AGENTS.md").to_str().unwrap(),
        ],
        Some(&home),
    );
    assert_eq!(
        ec_ng, 2,
        "saving over scanned non-git ancestor AGENTS.md must exit 2 (stdout={stdout_ng}, stderr={stderr_ng})"
    );
    assert!(stdout_ng.contains("save_guard_protected_root"));
    assert_eq!(
        fs::read_to_string(nongit_parent.join("AGENTS.md")).unwrap(),
        orig_parent_agents
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn adapters_match_case_variant_nested_configs_skills_and_extensions() {
    let tmp = temp_case("case-variants");
    let lines: String = (0..120)
        .map(|_| "Rule line repeated for duplication check number one.")
        .collect::<Vec<_>>()
        .join("\n");
    let rule_body = format!("{lines}\n");
    let skill_body = format!("---\nname: x\ndescription: test skill description\n---\n{lines}\n");

    let run_scan = |proj: &Path, rt: &str| {
        let (ec, stdout, stderr) = run_acg(
            &[
                "scan",
                "--project",
                proj.to_str().unwrap(),
                "--runtime",
                rt,
                "--scope",
                "project",
                "--no-path-probe",
                "--format",
                "json",
            ],
            None,
        );
        assert_eq!(ec, 0, "scan failed for {rt}: {stderr}\n{stdout}");
        parse_doc(&stdout)
    };

    // 1. Nested docs/agents.md vs docs/AGENTS.md (Antigravity)
    let ag_up = tmp.join("ag_up");
    let ag_lo = tmp.join("ag_lo");
    fs::create_dir_all(ag_up.join("docs")).unwrap();
    fs::create_dir_all(ag_lo.join("docs")).unwrap();
    fs::write(ag_up.join("docs").join("AGENTS.md"), &rule_body).unwrap();
    fs::write(ag_lo.join("docs").join("agents.md"), &rule_body).unwrap();
    let d_ag_up = run_scan(&ag_up, "antigravity");
    let d_ag_lo = run_scan(&ag_lo, "antigravity");
    assert!(budget_u64(&d_ag_up, "rawFileBytes") > 0);
    assert_eq!(
        budget_u64(&d_ag_lo, "rawFileBytes"),
        budget_u64(&d_ag_up, "rawFileBytes")
    );
    assert_eq!(
        budget_u64(&d_ag_lo, "ruleBytes"),
        budget_u64(&d_ag_up, "ruleBytes")
    );
    assert_eq!(findings_of(&d_ag_lo).len(), findings_of(&d_ag_up).len());

    // 2. Nested docs/claude.md vs docs/CLAUDE.md (Claude)
    let cl_up = tmp.join("cl_up");
    let cl_lo = tmp.join("cl_lo");
    fs::create_dir_all(cl_up.join("docs")).unwrap();
    fs::create_dir_all(cl_lo.join("docs")).unwrap();
    fs::write(cl_up.join("docs").join("CLAUDE.md"), &rule_body).unwrap();
    fs::write(cl_lo.join("docs").join("claude.md"), &rule_body).unwrap();
    let d_cl_up = run_scan(&cl_up, "claude");
    let d_cl_lo = run_scan(&cl_lo, "claude");
    assert!(budget_u64(&d_cl_up, "rawFileBytes") > 0);
    assert_eq!(
        budget_u64(&d_cl_lo, "rawFileBytes"),
        budget_u64(&d_cl_up, "rawFileBytes")
    );
    assert_eq!(
        budget_u64(&d_cl_lo, "ruleBytes"),
        budget_u64(&d_cl_up, "ruleBytes")
    );
    assert_eq!(findings_of(&d_cl_lo).len(), findings_of(&d_cl_up).len());

    // 3. Lowercase skill.md across all three runtimes
    for (rt, rel_dir) in [
        ("claude", ".claude/skills/x"),
        ("antigravity", ".agents/skills/x"),
        ("opencode", ".opencode/skills/x"),
    ] {
        let up = tmp.join(format!("skill_up_{rt}"));
        let lo = tmp.join(format!("skill_lo_{rt}"));
        fs::create_dir_all(up.join(rel_dir)).unwrap();
        fs::create_dir_all(lo.join(rel_dir)).unwrap();
        fs::write(up.join(rel_dir).join("SKILL.md"), &skill_body).unwrap();
        fs::write(lo.join(rel_dir).join("skill.md"), &skill_body).unwrap();
        let d_up = run_scan(&up, rt);
        let d_lo = run_scan(&lo, rt);
        assert!(
            budget_u64(&d_up, "rawFileBytes") > 0,
            "canonical SKILL.md must be loaded for {rt}"
        );
        assert_eq!(
            budget_u64(&d_lo, "rawFileBytes"),
            budget_u64(&d_up, "rawFileBytes"),
            "lowercase skill.md rawFileBytes mismatch for {rt}"
        );
        assert_eq!(
            findings_of(&d_lo).len(),
            findings_of(&d_up).len(),
            "lowercase skill.md finding count mismatch for {rt}"
        );
    }

    // 4. OpenCode opencode_skill_id must normalize lowercase /skill.md so permission "x": "deny" applies
    let oc_deny = tmp.join("oc_deny");
    fs::create_dir_all(oc_deny.join(".opencode/skills/x")).unwrap();
    fs::write(
        oc_deny.join("opencode.json"),
        r#"{"permission":{"skill":{"x":"deny"}}}"#,
    )
    .unwrap();
    fs::write(
        oc_deny.join(".opencode/skills/x/skill.md"),
        "---\nname: x\ndescription: denied skill description\n---\nbody\n",
    )
    .unwrap();
    let d_oc_deny = run_scan(&oc_deny, "opencode");
    assert!(budget_u64(&d_oc_deny, "rawFileBytes") > 0);
    assert_eq!(
        budget_u64(&d_oc_deny, "activeSkillModeledBytes"),
        0,
        "permission deny on 'x' must match lowercase .opencode/skills/x/skill.md"
    );

    // 5. Uppercase .MD extension in Antigravity and Claude rules dirs
    let ag_md = tmp.join("ag_upper_md");
    fs::create_dir_all(ag_md.join(".agents/rules")).unwrap();
    fs::write(
        ag_md.join(".agents/rules/TEST.MD"),
        "---\ntrigger: always_on\n---\n# Rule\n",
    )
    .unwrap();
    let d_ag_md = run_scan(&ag_md, "antigravity");
    assert!(
        budget_u64(&d_ag_md, "rawFileBytes") > 0,
        "Antigravity must load uppercase .MD rule files"
    );

    let cl_md = tmp.join("cl_upper_md");
    fs::create_dir_all(cl_md.join(".claude/rules")).unwrap();
    fs::write(cl_md.join(".claude/rules/TEST.MD"), "# Rule\n").unwrap();
    let d_cl_md = run_scan(&cl_md, "claude");
    assert!(
        budget_u64(&d_cl_md, "rawFileBytes") > 0,
        "Claude must load uppercase .MD rule files"
    );

    // 6. Synthetic secret canary in lowercase .claude/skills/x/skill.md must still trigger R09a without leaking
    let sec_proj = tmp.join("sec_lower_skill");
    fs::create_dir_all(sec_proj.join(".claude/skills/x")).unwrap();
    let ghp = synthetic_ghp_token();
    fs::write(
        sec_proj.join(".claude/skills/x/skill.md"),
        format!("---\nname: x\ndescription: test\n---\ntoken: {ghp}\n"),
    )
    .unwrap();
    let (ec_sec, out_sec, err_sec) = run_acg(
        &[
            "check",
            "--project",
            sec_proj.to_str().unwrap(),
            "--runtime",
            "claude",
            "--scope",
            "project",
            "--no-path-probe",
            "--format",
            "json",
        ],
        None,
    );
    let d_sec = parse_doc(&out_sec);
    assert_eq!(ec_sec, 1);
    assert!(count_rule(&d_sec, "R09a") >= 1);
    assert!(budget_u64(&d_sec, "rawFileBytes") > 0);
    assert!(!out_sec.contains(&ghp) && !err_sec.contains(&ghp));

    let _ = fs::remove_dir_all(&tmp);
}
