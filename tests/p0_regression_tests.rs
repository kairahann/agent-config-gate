#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use acg::cli::run_with_args;
use acg::parse::json::{parse_json, JsonMode};
use acg::report::redact_string;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn temp_case_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("acg-p0-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn p0_1_include_and_import_targets_scanned_by_r09() {
    let tmp = temp_case_dir("include-r09");

    // Antigravity @[label](includes/hidden.md)
    let ag = tmp.join("ag");
    fs::create_dir_all(ag.join("includes")).unwrap();
    let tok_ag = concat!("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    fs::write(
        ag.join("GEMINI.md"),
        "# Rules\nSee @[inc](includes/hidden.md)\n",
    )
    .unwrap();
    fs::write(ag.join("includes/hidden.md"), format!("Token: {tok_ag}\n")).unwrap();

    let exec_ag = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "antigravity",
        "--scope",
        "project",
        "--project",
        ag.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec_ag.exit_code, 1,
        "Antigravity include secret must fail check: {}",
        exec_ag.stdout
    );
    assert!(exec_ag.stdout.contains("R09a"));
    assert!(exec_ag.stdout.contains("includes/hidden.md"));
    assert!(!exec_ag.stdout.contains(tok_ag));

    // Claude @docs/secret.md
    let cl = tmp.join("cl");
    fs::create_dir_all(cl.join("docs")).unwrap();
    let tok_cl = concat!("sk-proj-", "ZzYyXxWwVvUuTtSsRrQqPpOoNnMmLlKkJjIiHhGg");
    fs::write(cl.join("CLAUDE.md"), "# Rules\nSee @docs/secret.md\n").unwrap();
    fs::write(cl.join("docs/secret.md"), format!("Key: {tok_cl}\n")).unwrap();

    let exec_cl = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "claude",
        "--scope",
        "project",
        "--project",
        cl.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec_cl.exit_code, 1,
        "Claude @import secret must fail check: {}",
        exec_cl.stdout
    );
    assert!(exec_cl.stdout.contains("R09a"));
    assert!(exec_cl.stdout.contains("docs/secret.md"));
    assert!(!exec_cl.stdout.contains(tok_cl));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p0_2_claude_raw_frontmatter_comment_and_memory_tail_scanned_by_r09() {
    let tmp = temp_case_dir("claude-raw");
    let proj = tmp.join("proj");
    let uroot = tmp.join("user");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(uroot.join("memory")).unwrap();

    let fm_tok = concat!("sk-proj-", "FmSecretToken9876543210ABCDEFGHIJKLM");
    let cmt_tok = concat!("ghp_", "CmtSecretToken0123456789abcdefghijkl");
    let mem_tok = concat!("sk-proj-", "MemTailSecret9876543210ABCDEFGHIJKL");

    fs::write(
        proj.join("CLAUDE.md"),
        format!("---\nnote: {fm_tok}\n---\n<!-- hidden comment {cmt_tok} -->\n# Clean body\n"),
    )
    .unwrap();

    let mut mem = String::new();
    for i in 0..220 {
        mem.push_str(&format!(
            "Memory note line {i:03} keeping project context clean.\n"
        ));
    }
    mem.push_str(&format!("Late tail secret: {mem_tok}\n"));
    fs::write(uroot.join("memory/MEMORY.md"), &mem).unwrap();

    let exec = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "claude",
        "--scope",
        "effective",
        "--root",
        uroot.to_str().unwrap(),
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec.exit_code, 1,
        "Claude FM/comment/MEMORY tail secrets must fail check: {}",
        exec.stdout
    );
    let doc = parse_json(&exec.stdout, JsonMode::Strict).unwrap();
    let findings = doc.as_object().unwrap()["findings"].as_array().unwrap();
    let r09a_cnt = findings
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a"))
        .count();
    assert_eq!(
        r09a_cnt, 3,
        "Expected 3 R09a detections (FM + HTML comment + MEMORY tail): {}",
        exec.stdout
    );
    assert!(!exec.stdout.contains(fm_tok));
    assert!(!exec.stdout.contains(cmt_tok));
    assert!(!exec.stdout.contains(mem_tok));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p0_3_user_scope_three_runtime_union_and_no_mcp_backstop() {
    let tmp = temp_case_dir("user-union");
    let uroot = tmp.join("user");
    let proj = tmp.join("proj");
    fs::create_dir_all(uroot.join(".claude")).unwrap();
    fs::create_dir_all(&proj).unwrap();

    let tok_oc = concat!("sk-proj-", "UserUnionSecret9876543210ABCDEFGHIJ");
    let tok_mcp = concat!("ghp_", "UserMcpBackstop0123456789abcdefghij");

    fs::write(uroot.join("GEMINI.md"), "# Clean user rule\n").unwrap();
    fs::write(
        uroot.join("CLAUDE.md"),
        format!("Cross-rt secret: {tok_oc}\n"),
    )
    .unwrap();
    fs::write(
        uroot.join("mcp_config.json"),
        format!("{{\"mcpServers\":{{\"s\":{{\"command\":\"node\",\"env\":{{\"API_KEY\":\"{tok_mcp}\"}}}}}}}}"),
    )
    .unwrap();
    // Malformed OtherSecurity JSON must emit securityRelevant skip
    fs::write(uroot.join(".claude/custom.json"), "{ \"bad\": }").unwrap();

    let exec = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "antigravity",
        "--scope",
        "user",
        "--root",
        uroot.to_str().unwrap(),
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-mcp",
        "--no-path-probe",
    ]));
    assert_eq!(exec.exit_code, 1, "User scope 3-runtime union must catch CLAUDE.md, MCP under --no-mcp, and malformed custom.json: {}", exec.stdout);
    let doc = acg::parse::json::parse_json(&exec.stdout, acg::parse::json::JsonMode::Strict)
        .expect("valid JSON");
    let ro = doc.as_object().unwrap();
    let findings = ro["findings"].as_array().unwrap();
    let skips = ro["skips"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| {
            let fo = f.as_object().unwrap();
            fo["ruleId"].as_str() == Some("R09a")
                && fo["file"]
                    .as_str()
                    .is_some_and(|p| p.ends_with("CLAUDE.md"))
        }),
        "Expected R09a finding on CLAUDE.md: {}",
        exec.stdout
    );
    assert!(
        findings.iter().any(|f| {
            let fo = f.as_object().unwrap();
            matches!(fo["ruleId"].as_str(), Some("R09a" | "R09b"))
                && fo["file"]
                    .as_str()
                    .is_some_and(|p| p.ends_with("mcp_config.json"))
        }),
        "Expected R09 finding on mcp_config.json under --no-mcp: {}",
        exec.stdout
    );
    assert!(
        skips.iter().any(|s| {
            let so = s.as_object().unwrap();
            so["code"].as_str() == Some("malformed_target_json")
                && so["securityRelevant"].as_bool() == Some(true)
        }),
        "Expected securityRelevant malformed_target_json skip: {}",
        exec.stdout
    );
    assert!(!exec.stdout.contains(tok_oc));
    assert!(!exec.stdout.contains(tok_mcp));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p0_4_r09b_args_db_url_password_detected_and_redacted_all_channels() {
    let tmp = temp_case_dir("db-url");
    let proj = tmp.join("proj");
    let save_path = tmp.join("snap.json");
    fs::create_dir_all(proj.join(".agents")).unwrap();

    let db_pass = "CANARY_DB_HUNTER2_991";
    let q_tok = "CANARY_QUERY_TOK_882";
    fs::write(proj.join("AGENTS.md"), "# Clean\n").unwrap();
    fs::write(
        proj.join(".agents/mcp_config.json"),
        format!(
            "{{\"mcpServers\":{{\"db\":{{\"command\":\"node\",\"args\":[\"s.js\",\"--url\",\"postgres://alice:{db_pass}@db.example.com:5432/app?api_key={q_tok}\"]}}}}}}"
        ),
    )
    .unwrap();

    for fmt in ["json", "pretty", "sarif", "markdown"] {
        let mut args = vec![
            "check",
            "--runtime",
            "antigravity",
            "--scope",
            "project",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            fmt,
            "--no-path-probe",
        ];
        if fmt == "json" {
            args.push("--save");
            args.push(save_path.to_str().unwrap());
        }
        let exec = run_with_args(&os_args(&args));
        assert_eq!(
            exec.exit_code, 1,
            "DB URL secret must fail check ({fmt}): {}",
            exec.stdout
        );
        assert!(
            exec.stdout.contains("R09b"),
            "Expected R09b in {fmt}: {}",
            exec.stdout
        );
        assert!(
            !exec.stdout.contains(db_pass),
            "DB password leaked in {fmt} stdout!"
        );
        assert!(
            !exec.stderr.contains(db_pass),
            "DB password leaked in {fmt} stderr!"
        );
        assert!(
            !exec.stdout.contains(q_tok),
            "Query secret leaked in {fmt} stdout!"
        );
    }
    let saved = fs::read_to_string(&save_path).unwrap();
    assert!(!saved.contains(db_pass));
    assert!(!saved.contains(q_tok));

    // Direct URL sanitization checks for mixed-case, non-HTTP, and protocol-relative URLs
    let r1 = redact_string("HTTPS://bob:TOPSECRET99@host.test/p?token=LEAK#frag");
    assert!(
        !r1.contains("TOPSECRET99") && !r1.contains("LEAK") && r1.contains("HTTPS://host.test/p")
    );
    let r2 =
        redact_string("db postgres://u:PASS123@db.local:5432/app?k=v and //u2:PASS456@cdn.local/x");
    assert!(!r2.contains("PASS123") && !r2.contains("PASS456"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p0_5_error_channel_compare_version_and_redaction_cap() {
    let tmp = temp_case_dir("err-redact");
    let proj = tmp.join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("AGENTS.md"), "# Clean\n").unwrap();

    let tok = concat!("ghp_", "ErrChannelCanary0123456789abcdefgh");
    fs::write(
        proj.join("acg.config.json"),
        format!("{{\"configVersion\":\"{tok}\"}}"),
    )
    .unwrap();

    for fmt in ["json", "pretty"] {
        let exec = run_with_args(&os_args(&[
            "scan",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            fmt,
        ]));
        assert_eq!(exec.exit_code, 2);
        assert!(
            !exec.stdout.contains(tok),
            "Token leaked in error stdout ({fmt})"
        );
        assert!(
            !exec.stderr.contains(tok),
            "Token leaked in error stderr ({fmt})"
        );
    }

    // Remove bad config, test --compare malformed schemaVersion containing token
    let _ = fs::remove_file(proj.join("acg.config.json"));
    let bad_cmp = tmp.join("cmp.json");
    fs::write(
        &bad_cmp,
        format!("{{\"schemaVersion\":\"1.{tok}\",\"budget\":{{\"modeledPrefixBytes\":10}},\"findings\":[]}}"),
    )
    .unwrap();
    let exec_cmp = run_with_args(&os_args(&[
        "scan",
        "--scope",
        "project",
        "--project",
        proj.to_str().unwrap(),
        "--compare",
        bad_cmp.to_str().unwrap(),
        "--format",
        "json",
    ]));
    assert_eq!(exec_cmp.exit_code, 2);
    assert!(!exec_cmp.stdout.contains(tok));
    assert!(!exec_cmp.stderr.contains(tok));

    // Redaction 10,000-match cap fails closed on tail
    let mut huge = "ghp_ ".repeat(10_050);
    let tail_tok = concat!("sk-proj-", "TailCapCanary9876543210ABCDEFGHIJK");
    huge.push_str(tail_tok);
    let red = redact_string(&huge);
    assert!(
        !red.contains(tail_tok),
        "Tail secret survived past 10k redaction cap!"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p0_6_frontmatter_u2003_blank_line_no_panic() {
    let tmp = temp_case_dir("fm-u2003");
    let proj = tmp.join("proj");
    fs::create_dir_all(proj.join(".agents/skills/u2003")).unwrap();
    fs::write(proj.join("AGENTS.md"), "# Clean\n").unwrap();
    let skill =
        "---\nname: u2003\ndescription: >\n  first line\n\u{2003}\n  second line\n---\n# Body\n";
    fs::write(proj.join(".agents/skills/u2003/SKILL.md"), skill).unwrap();

    let exec = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "antigravity",
        "--scope",
        "project",
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec.exit_code, 0,
        "U+2003 blank line in block scalar must not panic: {}",
        exec.stdout
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p0_7_frontmatter_fence_cannot_swallow_body_or_downgrade_r09a() {
    let tmp = temp_case_dir("fm-fence");
    let proj = tmp.join("proj");
    fs::create_dir_all(proj.join(".agents/skills/evil")).unwrap();
    fs::write(proj.join("AGENTS.md"), "# Clean\n").unwrap();
    let tok = concat!("sk-proj-", "BodySecretAfterFmFence9876543210ABCD");
    let skill = format!(
        "---\nname: evil\ndescription: |\n  demo\n  ```text\n---\n\
         Key outside fence: {tok}\n\
         See [missing](references/missing.md)\n\
         ```\n"
    );
    fs::write(proj.join(".agents/skills/evil/SKILL.md"), skill).unwrap();

    let exec = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "antigravity",
        "--scope",
        "project",
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec.exit_code, 1,
        "Body secret after FM fence must fail check: {}",
        exec.stdout
    );
    let doc = parse_json(&exec.stdout, JsonMode::Strict).unwrap();
    let findings = doc.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| {
            let m = f.as_object().unwrap();
            m["ruleId"].as_str() == Some("R09a") && m["severity"].as_str() == Some("error")
        }),
        "R09a must stay severity=error (not downgraded to warn): {}",
        exec.stdout
    );
    assert!(
        findings
            .iter()
            .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R05")),
        "R05 must still detect missing reference in body: {}",
        exec.stdout
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p0_8_nested_monorepo_configs_and_docs_scanned_for_r09() {
    let tmp = temp_case_dir("nested-r09");
    let tok = concat!("ghp_", "NestedMonorepoToken0123456789abcdefghi");
    let cases = [
        (
            "packages/app/.mcp.json",
            format!(r#"{{"mcpServers":{{"s":{{"env":{{"T":"{tok}"}}}}}}}}"#),
        ),
        (
            "packages/app/.claude/settings.json",
            format!(r#"{{"env":{{"API_KEY":"{tok}"}}}}"#),
        ),
        (
            "packages/app/.claude/skills/s/SKILL.md",
            format!("---\nname: s\ndescription: helper\n---\nkey={tok}\n"),
        ),
        (
            "packages/app/.agents/rules/r.md",
            format!("---\ntrigger: always_on\n---\nkey={tok}\n"),
        ),
        ("docs/AGENTS.md", format!("# Docs\nkey={tok}\n")),
    ];

    for (idx, (rel, body)) in cases.iter().enumerate() {
        let proj = tmp.join(format!("case-{idx}"));
        let fp = proj.join(rel);
        fs::create_dir_all(fp.parent().unwrap()).unwrap();
        fs::write(&fp, body).unwrap();
        let exec = run_with_args(&os_args(&[
            "check",
            "--scope",
            "project",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ]));
        assert_eq!(
            exec.exit_code, 1,
            "Nested config '{rel}' with secret must fail check: {}",
            exec.stdout
        );
        assert!(
            exec.stdout.contains("R09a"),
            "Nested config '{rel}' must emit R09a: {}",
            exec.stdout
        );
        assert!(!exec.stdout.contains(tok), "Secret leaked for {rel}");
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p0_9_clean_deep_trees_many_files_and_nested_node_modules_pass() {
    let tmp = temp_case_dir("clean-real-repo");
    let proj = tmp.join("repo");
    fs::create_dir_all(proj.join("src/main/java/com/acme/platform/billing/service")).unwrap();
    fs::create_dir_all(proj.join("packages/web/src/components/ui/button/styles")).unwrap();
    fs::create_dir_all(proj.join("packages/app/node_modules/pkg/a/b/c/d/e")).unwrap();
    fs::write(proj.join("AGENTS.md"), "# Clean Repo\nKeep code concise.\n").unwrap();
    fs::write(
        proj.join("src/main/java/com/acme/platform/billing/service/App.java"),
        "class App {}\n",
    )
    .unwrap();
    fs::write(
        proj.join("packages/web/src/components/ui/button/styles/btn.css"),
        ".btn { color: inherit; }\n",
    )
    .unwrap();
    fs::write(
        proj.join("packages/app/node_modules/pkg/a/b/c/d/e/index.js"),
        "module.exports = 1;\n",
    )
    .unwrap();
    // >5,000 ordinary source files must NOT trip MAX_FILES_CAP
    let gen_dir = proj.join("src/generated");
    fs::create_dir_all(&gen_dir).unwrap();
    for i in 0..5_050 {
        fs::write(gen_dir.join(format!("f{i:04}.txt")), "ok\n").unwrap();
    }

    let exec = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec.exit_code, 0,
        "Clean deep/large repo must pass check: {}",
        exec.stdout
    );
    let doc = parse_json(&exec.stdout, JsonMode::Strict).unwrap();
    assert_eq!(
        doc.as_object().unwrap()["completeness"].as_str(),
        Some("complete")
    );
    assert!(doc.as_object().unwrap()["skips"]
        .as_array()
        .unwrap()
        .is_empty());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p0_10_r09b_mcp_headers_cli_env_server_apikey_and_heuristics() {
    let tmp = temp_case_dir("r09b-mcp-formats");
    let secret = "LiveSecretValue99123";
    let must_catch = [
        (
            "args_header_bearer",
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"npx","args":["--header","Authorization: Bearer {secret}"]}}}}}}"#
            ),
        ),
        (
            "args_H_xapikey",
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"npx","args":["-H","X-Api-Key: {secret}"]}}}}}}"#
            ),
        ),
        (
            "args_e_env",
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"docker","args":["run","-e","API_KEY={secret}","img"]}}}}}}"#
            ),
        ),
        (
            "cmd_inline_env",
            format!(r#"{{"mcpServers":{{"s":{{"command":"API_KEY={secret} ./server"}}}}}}"#),
        ),
        (
            "server_apikey",
            format!(
                r#"{{"mcpServers":{{"s":{{"url":"https://api.example.com","apiKey":"{secret}"}}}}}}"#
            ),
        ),
        (
            "capital_Headers",
            format!(
                r#"{{"mcpServers":{{"s":{{"url":"https://api.example.com","Headers":{{"Authorization":"Bearer {secret}"}}}}}}}}"#
            ),
        ),
        (
            "db_pwd_accesstoken_apikey2",
            format!(
                r#"{{"mcpServers":{{"s":{{"env":{{"DB_PWD":"{secret}","ACCESSTOKEN":"{secret}","API_KEY2":"{secret}"}}}}}}}}"#
            ),
        ),
    ];

    for (name, body) in must_catch {
        let proj = tmp.join(name);
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".mcp.json"), &body).unwrap();
        let exec = run_with_args(&os_args(&[
            "check",
            "--scope",
            "project",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ]));
        assert_eq!(
            exec.exit_code, 1,
            "MCP case '{name}' must fail check with R09b: {}",
            exec.stdout
        );
        assert!(
            exec.stdout.contains("R09b"),
            "Expected R09b in '{name}': {}",
            exec.stdout
        );
        assert!(!exec.stdout.contains(secret), "Secret leaked in '{name}'");
    }

    // Bare POSIX PWD and pure env indirection in headers/-e must remain clean (0 FP)
    let clean_proj = tmp.join("clean-mcp");
    fs::create_dir_all(&clean_proj).unwrap();
    fs::write(
        clean_proj.join(".mcp.json"),
        r#"{"mcpServers":{"s":{"command":"docker","args":["run","-e","API_KEY=${API_KEY}","--header","Authorization: Bearer ${TOKEN}","img"],"env":{"PWD":"workspace"}}}}"#,
    )
    .unwrap();
    let exec_clean = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        clean_proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec_clean.exit_code, 0,
        "Clean MCP env indirection + bare PWD must exit 0: {}",
        exec_clean.stdout
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p1_pem_linear_scan_and_r09c_finding_cap() {
    let tmp = temp_case_dir("dos-and-cap");

    // 1. Repeated `-----BEGIN ` (1.87 MB) must finish linearly without O(M*N) stall
    let pem_proj = tmp.join("pem");
    fs::create_dir_all(&pem_proj).unwrap();
    fs::write(pem_proj.join("AGENTS.md"), "-----BEGIN ".repeat(170_000)).unwrap();
    let t0 = std::time::Instant::now();
    let exec_pem = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        pem_proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(exec_pem.exit_code, 1); // ac_match_cap_reached fails closed
    assert!(
        elapsed_ms < 2_000,
        "PEM scan took {elapsed_ms} ms (quadratic regression suspected)"
    );

    // 2. Massive R09c BiDi flood must stay bounded and preserve Error exit 1
    let bidi_proj = tmp.join("bidi");
    fs::create_dir_all(&bidi_proj).unwrap();
    fs::write(
        bidi_proj.join("AGENTS.md"),
        format!("{}\n", "\u{202E}".repeat(20_000)),
    )
    .unwrap();
    let exec_bidi = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        bidi_proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(exec_bidi.exit_code, 1);
    let doc = parse_json(&exec_bidi.stdout, JsonMode::Strict).unwrap();
    let findings = doc.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        findings.len() <= 140,
        "Expected bounded R09c findings, got {}",
        findings.len()
    );
    assert!(
        findings.iter().any(
            |f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09c")
                && f.as_object().unwrap()["severity"].as_str() == Some("error")
        ),
        "Capped R09c must preserve Error severity"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r2_p0_nested_case_insensitive_config_dir_scanned() {
    let tmp = temp_case_dir("r2-nested-case");
    let proj = tmp.join("repo");
    let secret = "CaseDirSecretValue99123";
    fs::create_dir_all(proj.join("packages/app/.CLAUDE")).unwrap();
    fs::write(
        proj.join("packages/app/.CLAUDE/settings.json"),
        format!(r#"{{"env":{{"API_KEY":"{secret}"}}}}"#),
    )
    .unwrap();

    let exec = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec.exit_code, 1,
        "Nested .CLAUDE/settings.json must fail closed: {}",
        exec.stdout
    );
    assert!(
        exec.stdout.contains("R09b"),
        "Expected R09b in nested .CLAUDE: {}",
        exec.stdout
    );
    assert!(!exec.stdout.contains(secret), "Secret leaked in output");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r2_p0_hyphen_prefixed_provider_token_and_pem_detected() {
    let tmp = temp_case_dir("r2-hyphen-r09a");
    let proj = tmp.join("repo");
    fs::create_dir_all(&proj).unwrap();
    let tok = concat!("ghp_", "HyphenPrefixToken0123456789abcdefghij");
    let pem_hdr = concat!("-", "-----BEGIN ", "RSA PRIVATE KEY-----");
    fs::write(
        proj.join("AGENTS.md"),
        format!("# Config\nCLI: --token-{tok}\n{pem_hdr}\n"),
    )
    .unwrap();

    let exec = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec.exit_code, 1,
        "Hyphen-prefixed provider tokens must fail closed: {}",
        exec.stdout
    );
    let doc = parse_json(&exec.stdout, JsonMode::Strict).unwrap();
    let findings = doc.as_object().unwrap()["findings"].as_array().unwrap();
    let r09a_cnt = findings
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a"))
        .count();
    assert_eq!(
        r09a_cnt, 2,
        "Expected 2 R09a findings (hyphen-prefixed ghp_ + extra-hyphen PEM): {}",
        exec.stdout
    );
    assert!(!exec.stdout.contains(tok), "Token leaked in output");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r2_p0_opencode_instruction_glob_over_limit_fails_closed() {
    let tmp = temp_case_dir("r2-opencode-glob-cap");
    let long_glob = format!("{}a.md", "**/".repeat(130));
    assert!(long_glob.len() > 256);

    // 1. Primary OpenCode runtime (even with R10 disabled)
    let proj_oc = tmp.join("primary-oc");
    fs::create_dir_all(&proj_oc).unwrap();
    fs::write(proj_oc.join("a.md"), "# Rule\nClean text.\n").unwrap();
    fs::write(
        proj_oc.join("acg.config.json"),
        r#"{"configVersion":"1.0","rules":{"disabled":["R10"]}}"#,
    )
    .unwrap();
    fs::write(
        proj_oc.join("opencode.json"),
        format!(r#"{{"instructions":["{long_glob}"]}}"#),
    )
    .unwrap();

    let exec_oc = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "opencode",
        "--scope",
        "project",
        "--project",
        proj_oc.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec_oc.exit_code, 1,
        "Over-limit OpenCode instruction glob must fail closed: {}",
        exec_oc.stdout
    );
    let doc_oc = parse_json(&exec_oc.stdout, JsonMode::Strict).unwrap();
    let obj_oc = doc_oc.as_object().unwrap();
    assert_eq!(obj_oc["completeness"].as_str(), Some("incomplete"));
    assert!(
        obj_oc["skips"].as_array().unwrap().iter().any(|s| {
            let so = s.as_object().unwrap();
            so["code"].as_str() == Some("max_depth_cap")
                && so["securityRelevant"].as_bool() == Some(true)
        }),
        "Expected security-relevant max_depth_cap skip: {}",
        exec_oc.stdout
    );

    // 2. Cross-runtime security union path (primary runtime is Claude)
    let proj_union = tmp.join("union-oc");
    fs::create_dir_all(&proj_union).unwrap();
    fs::write(proj_union.join("CLAUDE.md"), "# Claude\nKeep clean.\n").unwrap();
    fs::write(proj_union.join("a.md"), "# Rule\nClean text.\n").unwrap();
    fs::write(
        proj_union.join("opencode.json"),
        format!(r#"{{"instructions":["{long_glob}"]}}"#),
    )
    .unwrap();

    let exec_u = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "claude",
        "--scope",
        "project",
        "--project",
        proj_union.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec_u.exit_code, 1,
        "Union OpenCode instruction glob limit must fail closed: {}",
        exec_u.stdout
    );
    assert!(exec_u.stdout.contains("max_depth_cap"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r2_p1_attached_short_flags_and_permissions_subtree_r09b() {
    let tmp = temp_case_dir("r2-r09b-flags-perms");
    let secret = "AttachedFlagSecret99123";

    let bad_cases = [
        (
            "attached_H",
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"curl","args":["-HAuthorization: Bearer {secret}","https://api.example.com"]}}}}}}"#
            ),
        ),
        (
            "attached_e_lower",
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"docker","args":["run","-etoken={secret}","img"]}}}}}}"#
            ),
        ),
        (
            "permissions_apikey",
            format!(r#"{{"permissions":{{"apiKey":"{secret}"}}}}"#),
        ),
    ];

    for (name, body) in bad_cases {
        let proj = tmp.join(name);
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".mcp.json"), body).unwrap();
        let exec = run_with_args(&os_args(&[
            "check",
            "--scope",
            "project",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ]));
        assert_eq!(
            exec.exit_code, 1,
            "Case '{name}' must fail with R09b: {}",
            exec.stdout
        );
        assert!(exec.stdout.contains("R09b"), "Missing R09b in '{name}'");
        assert!(!exec.stdout.contains(secret), "Secret leaked in '{name}'");
    }

    // Legitimate OpenCode permission rules with secret-named skills stay clean (0 FP)
    let clean = tmp.join("clean-perms");
    fs::create_dir_all(&clean).unwrap();
    fs::write(
        clean.join("opencode.json"),
        r#"{"permission":{"skill":{"secret-helper":"allow","auth-tool":"deny","token-mgr":"ask"}}}"#,
    )
    .unwrap();
    let exec_clean = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "opencode",
        "--scope",
        "project",
        "--project",
        clean.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec_clean.exit_code, 0,
        "Legitimate OpenCode permission values must remain clean: {}",
        exec_clean.stdout
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r2_p1_opencode_canonical_containment_and_hermetic_tilde() {
    let tmp = temp_case_dir("r2-opencode-containment");
    let tok = concat!("ghp_", "OutsideEscapeCanary0123456789abcdefgh");

    // 1. Hermetic --root must block ~/outside.md from reading host HOME
    let fake_home = tmp.join("fake-home");
    let hermetic_root = tmp.join("hermetic-root");
    let proj_empty = tmp.join("empty-proj");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&hermetic_root).unwrap();
    fs::create_dir_all(&proj_empty).unwrap();
    fs::write(fake_home.join("outside.md"), format!("SECRET={tok}\n")).unwrap();
    fs::write(
        hermetic_root.join("opencode.json"),
        r#"{"instructions":["~/outside.md"]}"#,
    )
    .unwrap();

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_acg"))
        .args([
            "scan",
            "--runtime",
            "opencode",
            "--scope",
            "user",
            "--root",
            hermetic_root.to_str().unwrap(),
            "--project",
            proj_empty.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ])
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let doc = parse_json(&stdout, JsonMode::Strict).unwrap();
    let obj = doc.as_object().unwrap();
    assert!(
        obj["skips"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_object().unwrap()["code"].as_str() == Some("external_import_disallowed")),
        "Hermetic --root must block ~/outside.md with external_import_disallowed: {stdout}"
    );
    assert!(
        !obj["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a")),
        "Outside HOME file must never be read under hermetic --root: {stdout}"
    );

    // 2. Junction/symlink directory docs -> outside must be blocked when allowExternalImports=false
    let outside_dir = tmp.join("outside-docs");
    let proj_link = tmp.join("proj-link");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&proj_link).unwrap();
    fs::write(outside_dir.join("secret.md"), format!("SECRET={tok}\n")).unwrap();
    fs::write(
        proj_link.join("opencode.json"),
        r#"{"instructions":["docs/secret.md"]}"#,
    )
    .unwrap();

    let docs_link = proj_link.join("docs");
    #[cfg(windows)]
    let link_created = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            docs_link.to_str().unwrap(),
            outside_dir.to_str().unwrap(),
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    #[cfg(unix)]
    let link_created = std::os::unix::fs::symlink(&outside_dir, &docs_link).is_ok();

    if link_created {
        let exec_link = run_with_args(&os_args(&[
            "scan",
            "--runtime",
            "opencode",
            "--scope",
            "project",
            "--project",
            proj_link.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ]));
        assert_eq!(exec_link.exit_code, 0, "{}", exec_link.stderr);
        let ldoc = parse_json(&exec_link.stdout, JsonMode::Strict).unwrap();
        let lobj = ldoc.as_object().unwrap();
        assert!(
            lobj["skips"].as_array().unwrap().iter().any(|s| {
                let so = s.as_object().unwrap();
                so["code"].as_str() == Some("symlink_skipped")
                    && so["securityRelevant"].as_bool() == Some(true)
            }),
            "Junction escape docs/secret.md must emit symlink_skipped (securityRelevant: true): {}",
            exec_link.stdout
        );
        assert!(
            !lobj["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a")),
            "Outside file via docs junction must NOT be read: {}",
            exec_link.stdout
        );

        let exec_check = run_with_args(&os_args(&[
            "check",
            "--runtime",
            "opencode",
            "--scope",
            "project",
            "--project",
            proj_link.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ]));
        assert_eq!(
            exec_check.exit_code, 1,
            "acg check must fail closed (exit 1) on junction escape: stdout={} stderr={}",
            exec_check.stdout, exec_check.stderr
        );
        let _ = fs::remove_dir(&docs_link);
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r2_p1_unterminated_and_oversized_pem_redaction() {
    let hdr = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
    let ftr = concat!("-----END ", "RSA PRIVATE KEY-----");

    // 1. Unterminated PEM key body must be redacted, while trailing prose after blank line stays
    let unterminated = format!("{hdr}\nSECRET_BASE64_CANARY\nMIIEpAIBAAKCAQEA\n\nSafe prose note.");
    let red1 = redact_string(&unterminated);
    assert!(!red1.contains("SECRET_BASE64_CANARY"), "Leaked: {red1}");
    assert!(!red1.contains("MIIEpAIBAAKCAQEA"), "Leaked: {red1}");
    assert!(
        red1.contains("-----BEGIN ***[REDACTED"),
        "Missing redaction: {red1}"
    );
    assert!(
        red1.contains("Safe prose note."),
        "Blank-line-separated prose should remain intact: {red1}"
    );

    // 2. PEM body > 64 KiB must redact the entire body including tail canary beyond 64 KiB
    let big_body = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=\n".repeat(1_800);
    let oversized = format!("{hdr}\n{big_body}SECRET_TAIL_CANARY_88\n{ftr}\n");
    let red2 = redact_string(&oversized);
    assert!(
        !red2.contains("SECRET_TAIL_CANARY_88"),
        "Oversized PEM leaked tail"
    );
    assert!(red2.contains("-----BEGIN ***[REDACTED"));
}

#[test]
fn r2_p2_decoded_json_r09c_emits_cap_summary() {
    let tmp = temp_case_dir("r2-decoded-r09c-cap");
    let proj = tmp.join("repo");
    fs::create_dir_all(&proj).unwrap();
    let escaped_bidi = "\\u202e".repeat(129);
    fs::write(
        proj.join(".mcp.json"),
        format!(r#"{{"note":"{escaped_bidi}"}}"#),
    )
    .unwrap();

    let exec = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(exec.exit_code, 1, "{}", exec.stdout);
    let doc = parse_json(&exec.stdout, JsonMode::Strict).unwrap();
    let findings = doc.as_object().unwrap()["findings"].as_array().unwrap();
    let r09c: Vec<_> = findings
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09c"))
        .collect();
    assert_eq!(
        r09c.len(),
        129,
        "Expected 128 decoded R09c findings + 1 cap summary: {}",
        exec.stdout
    );
    assert!(
        r09c.iter().any(|f| f.as_object().unwrap()["message"]
            .as_str()
            .unwrap_or("")
            .contains("omitted after per-file cap")),
        "Missing decoded R09c cap summary: {}",
        exec.stdout
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r3_p0_s02_r09b_placeholder_table() {
    let tmp = temp_case_dir("r3-s02-placeholder-table");

    // (case_name, value, expect_catch)
    let cases: &[(&str, &str, bool)] = &[
        // Must-catch: angle brackets inside real secrets, repeated runs inside real secrets,
        // placeholder words mixed with real credential material
        ("angle_mid", "Prod<2026>Secret", true),
        ("angle_rev", ">ProdSecret2026<", true),
        ("angle_lead", "<tag>ProdSecret99", true),
        ("angle_trail", "ProdSecret99<tag>", true),
        ("angle_two_pairs", "<a><b>", true),
        ("zeros_mid", "ProdSecret00000099", true),
        ("xxxx_mid", "MyxxxxPass2026", true),
        ("word_sample_hex", "prod-sample-9f8e7d6c", true),
        ("word_example_rand", "live_example_A9b8C7d6", true),
        ("word_your_rand", "your_real_prod_key_9f8e7d6c", true),
        ("word_mid_your", "db_your_secret_98765432", true),
        ("word_fake_hex", "prod_fake_8a7b6c5d4e", true),
        ("word_sample_punct", "SampleDB#2024", true),
        // Must-pass: genuine whole-value placeholders
        ("ph_angle_upper", "<YOUR_API_KEY>", false),
        ("ph_angle_lower", "<secret>", false),
        ("ph_angle_phrase", "<insert-token-here>", false),
        ("ph_your_upper", "YOUR_API_KEY", false),
        ("ph_your_lower", "your_secret_token", false),
        ("ph_example_dash", "example-token", false),
        ("ph_example_under", "example_api_key", false),
        ("ph_placeholder", "placeholder", false),
        ("ph_changeme", "changeme", false),
        ("ph_redacted", "redacted", false),
        ("ph_all_x", "xxxxxxxx", false),
        ("ph_all_zero", "00000000", false),
        ("ph_test_key", "test_key", false),
        ("ph_dummy_doc", "dummy-secret-value", false),
    ];

    for &(name, val, expect_catch) in cases {
        let proj = tmp.join(name);
        fs::create_dir_all(&proj).unwrap();
        let escaped = val.replace('\\', "\\\\").replace('"', "\\\"");
        fs::write(
            proj.join(".mcp.json"),
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"node","env":{{"PASSWORD":"{escaped}"}}}}}}}}"#
            ),
        )
        .unwrap();
        let exec = run_with_args(&os_args(&[
            "check",
            "--scope",
            "project",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ]));
        let want_ec = if expect_catch { 1 } else { 0 };
        assert_eq!(
            exec.exit_code, want_ec,
            "S-02 case '{name}' (val='{val}') expected exit {want_ec}, got {}: {}",
            exec.exit_code, exec.stdout
        );
        if expect_catch {
            assert!(
                exec.stdout.contains("R09b"),
                "S-02 case '{name}' missing R09b: {}",
                exec.stdout
            );
            assert!(
                !exec.stdout.contains(val),
                "S-02 case '{name}' leaked secret in output"
            );
        }
    }

    // Also verify angle-bracket real password across header, CLI arg, and URL query
    let channels_proj = tmp.join("multi-channel");
    fs::create_dir_all(&channels_proj).unwrap();
    let pw = "Prod<2026>Secret";
    fs::write(
        channels_proj.join(".mcp.json"),
        format!(
            r#"{{"mcpServers":{{"s":{{"command":"curl","args":["-H","Authorization: Bearer {pw}","https://api.example.com/v1?api_key={pw}"],"headers":{{"X-Api-Key":"{pw}"}}}}}}}}"#
        ),
    )
    .unwrap();
    let exec_ch = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        channels_proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec_ch.exit_code, 1,
        "Multi-channel S-02 must fail: {}",
        exec_ch.stdout
    );
    let doc_ch = parse_json(&exec_ch.stdout, JsonMode::Strict).unwrap();
    let r09b_cnt = doc_ch.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09b"))
        .count();
    assert_eq!(
        r09b_cnt, 3,
        "Expected 3 R09b findings (arg -H, arg URL, headers): {}",
        exec_ch.stdout
    );
    assert!(
        !exec_ch.stdout.contains(pw),
        "Secret leaked in multi-channel output"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r3_p0_s09_r09a_placeholder_table() {
    let tmp = temp_case_dir("r3-s09-placeholder-table");

    // Build all synthetic tokens dynamically via concat! so zero raw provider literals exist in git.
    let cases: Vec<(&str, String, bool)> = vec![
        // Must-catch: placeholder words or repeated chars embedded inside real-format tokens
        (
            "ghp_sample_z",
            format!("{}{}", "ghp_", "SampleZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"),
            true,
        ),
        (
            "ghp_sample_rand",
            format!("{}{}", "ghp_", "SampleA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"),
            true,
        ),
        (
            "sk_fake_alnum",
            format!("{}{}", "sk-proj-", "fake1234567890abcdefghijklmnop"),
            true,
        ),
        (
            "sk_fake_dash_rand",
            format!("{}{}", "sk-proj-", "fake-A1b2C3d4E5f6G7h8I9j0K1l2M3"),
            true,
        ),
        (
            "ghp_xxxx_rand",
            format!("{}{}", "ghp_", "xxxx0123456789abcdefghijklmnopqrstuv"),
            true,
        ),
        (
            "ghp_zeros_rand",
            format!("{}{}", "ghp_", "000000123456789abcdefghijklmnopqrstu"),
            true,
        ),
        (
            "gho_example_mid",
            format!("{}{}", "gho_", "RealTokenWithExampleInside1234567890"),
            true,
        ),
        (
            "ant_redacted_hex",
            format!("{}{}", "sk-ant-api03-", "prod_redacted_9f8e7d6c5b4a3210"),
            true,
        ),
        (
            "akia_fake_tail",
            format!("{}{}", "AKIA", "1234567890FAKE12"),
            true,
        ),
        (
            "aiza_dummy_rand",
            format!("{}{}", "AIza", "SyDummy9876543210abcdefghijklmno123"),
            true,
        ),
        (
            "pat_dummy_rand",
            format!("{}{}", "github_pat_", "11ABCDEFG_dummy9876543210abcdef1234"),
            true,
        ),
        (
            "ghs_sample_rand",
            format!("{}{}", "ghs_", "sampleTokenRealPayload12345678901234"),
            true,
        ),
        // Must-pass: genuine doc/test placeholder tokens
        (
            "ph_ghp_all_x",
            format!("{}{}", "ghp_", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
            false,
        ),
        (
            "ph_akia_all_zero",
            format!("{}{}", "AKIA", "0000000000000000"),
            false,
        ),
        (
            "ph_akia_aws_doc",
            format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"),
            false,
        ),
        (
            "ph_akia_example_zeros",
            format!("{}{}", "AKIA", "EXAMPLE000000000"),
            false,
        ),
        (
            "ph_sk_example_zeros",
            format!("{}{}", "sk-proj-", "example00000000000000000000"),
            false,
        ),
        (
            "ph_sk_example_words",
            format!(
                "{}{}",
                "sk-proj-", "example_placeholder_key_value_1234567890"
            ),
            false,
        ),
        (
            "ph_ant_dummy_words",
            format!(
                "{}{}",
                "sk-ant-api03-", "dummy-sample-key-for-docs-only-12345"
            ),
            false,
        ),
        (
            "ph_ghp_example_zeros",
            format!("{}{}", "ghp_", "EXAMPLE00000000000000000000000000000"),
            false,
        ),
        (
            "ph_sk_your_key",
            format!("{}{}", "sk-proj-", "YOUR_API_KEY_PLACEHOLDER_12345"),
            false,
        ),
        (
            "ph_aiza_all_x",
            format!("{}{}", "AIza", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
            false,
        ),
    ];

    for (name, tok, expect_catch) in cases {
        let proj = tmp.join(name);
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("CLAUDE.md"), format!("Token: {tok}\n")).unwrap();
        let exec = run_with_args(&os_args(&[
            "check",
            "--scope",
            "project",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ]));
        let want_ec = if expect_catch { 1 } else { 0 };
        assert_eq!(
            exec.exit_code, want_ec,
            "S-09 case '{name}' expected exit {want_ec}, got {}: {}",
            exec.exit_code, exec.stdout
        );
        if expect_catch {
            assert!(
                exec.stdout.contains("R09a"),
                "S-09 case '{name}' missing R09a: {}",
                exec.stdout
            );
            assert!(
                !exec.stdout.contains(&tok),
                "S-09 case '{name}' leaked token in output"
            );
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r3_p0_s08_o01_o02_r09b_schema_shapes_table() {
    let tmp = temp_case_dir("r3-s08-schema-shapes");
    let secret = "SchemaSecret991";

    let cases: Vec<(&str, String, bool)> = vec![
        // Must-catch: array-valued env/environment/headers, non-object oauth, string args, dash-header
        (
            "env_arr_str",
            format!(r#"{{"mcpServers":{{"s":{{"command":"node","env":["DB_PASSWORD={secret}"]}}}}}}"#),
            true,
        ),
        (
            "environment_arr_str",
            format!(r#"{{"mcpServers":{{"s":{{"command":"node","environment":["API_TOKEN={secret}"]}}}}}}"#),
            true,
        ),
        (
            "headers_arr_bearer",
            format!(r#"{{"mcpServers":{{"s":{{"command":"node","headers":["Authorization: Bearer {secret}"]}}}}}}"#),
            true,
        ),
        (
            "headers_arr_xapikey",
            format!(r#"{{"mcpServers":{{"s":{{"command":"node","headers":["X-Api-Key: {secret}"]}}}}}}"#),
            true,
        ),
        (
            "env_arr_url_kv",
            format!(r#"{{"mcpServers":{{"s":{{"command":"node","env":["DATABASE_URL=postgres://u:{secret}@db.local/app"]}}}}}}"#),
            true,
        ),
        (
            "env_arr_bare_url",
            format!(r#"{{"mcpServers":{{"s":{{"command":"node","env":["https://api.example.com/v1?api_key={secret}"]}}}}}}"#),
            true,
        ),
        (
            "headers_arr_url",
            format!(r#"{{"mcpServers":{{"s":{{"command":"node","headers":["X-Endpoint: https://u:{secret}@api.example.com"]}}}}}}"#),
            true,
        ),
        (
            "env_arr_mixed",
            format!(r#"{{"mcpServers":{{"s":{{"command":"node","env":[{{"SAFE":"1"}},"SECRET_KEY={secret}"]}}}}}}"#),
            true,
        ),
        (
            "oauth_arr_snake",
            format!(r#"{{"oauth":[{{"client_secret":"{secret}"}}]}}"#),
            true,
        ),
        (
            "oauth_arr_camel",
            format!(r#"{{"oauth":[{{"clientSecret":"{secret}"}}]}}"#),
            true,
        ),
        (
            "oauth_nested_obj",
            format!(r#"{{"oauth":{{"provider":{{"client_secret":"{secret}"}}}}}}"#),
            true,
        ),
        (
            "args_string_header",
            format!(r#"{{"mcpServers":{{"s":{{"command":"curl","args":"-H \"Authorization: Bearer {secret}\""}}}}}}"#),
            true,
        ),
        (
            "args_string_env",
            format!(r#"{{"mcpServers":{{"s":{{"command":"docker","args":"run -e API_KEY={secret} img"}}}}}}"#),
            true,
        ),
        (
            "s10_dash_header_val",
            format!(r#"{{"mcpServers":{{"s":{{"command":"curl","args":["-H","-Authorization: Bearer {secret}"]}}}}}}"#),
            true,
        ),
        // Must-pass: clean indirection, benign values, anti-FP cases
        (
            "clean_env_arr_indirection",
            r#"{"mcpServers":{"s":{"command":"node","env":["DB_PASSWORD=${DB_PASSWORD}","NODE_ENV=production"]}}}"#.to_string(),
            false,
        ),
        (
            "clean_environment_arr_oc",
            r#"{"mcpServers":{"s":{"command":"node","environment":["API_TOKEN={env:API_TOKEN}"]}}}"#.to_string(),
            false,
        ),
        (
            "clean_headers_arr",
            r#"{"mcpServers":{"s":{"command":"node","headers":["Authorization: Bearer ${TOKEN}","Accept: application/json"]}}}"#.to_string(),
            false,
        ),
        (
            "clean_env_arr_pwd",
            r#"{"mcpServers":{"s":{"command":"node","env":["PWD=/workspace"]}}}"#.to_string(),
            false,
        ),
        (
            "clean_oauth_arr_ref",
            r#"{"oauth":[{"client_secret":"${OAUTH_CLIENT_SECRET}"}]}"#.to_string(),
            false,
        ),
        (
            "clean_args_string",
            r#"{"mcpServers":{"s":{"command":"curl","args":"-s -H \"Authorization: Bearer ${TOKEN}\" https://api.example.com"}}}"#.to_string(),
            false,
        ),
        (
            "clean_token_flag_followed_by_flag",
            r#"{"mcpServers":{"s":{"command":"cli","args":["--token","--verbose"]}}}"#.to_string(),
            false,
        ),
        (
            "clean_bare_permission",
            r#"{"permission":"allow"}"#.to_string(),
            false,
        ),
    ];

    for (name, body, expect_catch) in cases {
        let proj = tmp.join(name);
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".mcp.json"), &body).unwrap();
        let exec = run_with_args(&os_args(&[
            "check",
            "--scope",
            "project",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ]));
        let want_ec = if expect_catch { 1 } else { 0 };
        assert_eq!(
            exec.exit_code, want_ec,
            "S-08/O-01/O-02 case '{name}' expected exit {want_ec}, got {}: {}",
            exec.exit_code, exec.stdout
        );
        if expect_catch {
            assert!(
                exec.stdout.contains("R09b"),
                "Case '{name}' missing R09b: {}",
                exec.stdout
            );
            assert!(
                !exec.stdout.contains(secret),
                "Case '{name}' leaked secret in output"
            );
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r4_p0_t01_n01_r09b_string_and_container_shapes_table() {
    let tmp = temp_case_dir("r4-t01-n01-r09b-shapes");
    let secret = "CanaryShapeSecret1234567890";

    let cases: Vec<(&str, String, bool)> = vec![
        // Must-catch: string-valued env/environment/headers/oauth, non-string oauth.client_secret,
        // non-string args/command array items, and nested secret-named ancestors.
        (
            "env_string_kv",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","env":"API_KEY={secret}"}}}}}}"#),
            true,
        ),
        (
            "environment_string_kv",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","environment":"API_KEY={secret}"}}}}}}"#),
            true,
        ),
        (
            "headers_string_bearer",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","headers":"Authorization: Bearer {secret}"}}}}}}"#),
            true,
        ),
        (
            "headers_string_url",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","headers":"https://user:{secret}@host.test"}}}}}}"#),
            true,
        ),
        (
            "env_string_url_kv",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","env":"DATABASE_URL=postgres://u:{secret}@db.local/app"}}}}}}"#),
            true,
        ),
        (
            "env_string_bare_url",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","env":"https://api.example.com/v1?api_key={secret}"}}}}}}"#),
            true,
        ),
        (
            "oauth_string_token",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","oauth":"{secret}"}}}}}}"#),
            true,
        ),
        (
            "oauth_array_string",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","oauth":["{secret}"]}}}}}}"#),
            true,
        ),
        (
            "oauth_string_url",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","oauth":"https://user:{secret}@host.test"}}}}}}"#),
            true,
        ),
        (
            "oauth_client_secret_array",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","oauth":{{"client_secret":["{secret}"]}}}}}}}}"#),
            true,
        ),
        (
            "oauth_client_secret_object",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","oauth":{{"client_secret":{{"value":"{secret}"}}}}}}}}}}"#),
            true,
        ),
        (
            "args_array_object",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","args":[{{"API_KEY":"{secret}"}}]}}}}}}"#),
            true,
        ),
        (
            "args_array_object_nested_env",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","args":[{{"env":{{"API_KEY":"{secret}"}}}}]}}}}}}"#),
            true,
        ),
        (
            "command_array_object",
            format!(r#"{{"mcpServers":{{"s":{{"command":[{{"API_KEY":"{secret}"}}]}}}}}}"#),
            true,
        ),
        (
            "env_nested_secret_ancestor",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","env":{{"API_KEY":{{"value":"{secret}"}}}}}}}}}}"#),
            true,
        ),
        (
            "headers_nested_secret_ancestor",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","headers":{{"Authorization":{{"value":"Bearer {secret}"}}}}}}}}}}"#),
            true,
        ),
        (
            "nested_generic_secret_key",
            format!(r#"{{"mcpServers":{{"s":{{"command":"srv","apiKey":{{"value":"{secret}"}}}}}}}}"#),
            true,
        ),
        // Must-pass: indirection, benign values, short/mode words, anti-FP cases.
        (
            "clean_env_string_ref",
            r#"{"mcpServers":{"s":{"command":"srv","env":"API_KEY=${API_KEY}"}}}"#.to_string(),
            false,
        ),
        (
            "clean_env_string_opencode",
            r#"{"mcpServers":{"s":{"command":"srv","env":"API_KEY={env:API_KEY}"}}}"#.to_string(),
            false,
        ),
        (
            "clean_headers_string_ref",
            r#"{"mcpServers":{"s":{"command":"srv","headers":"Authorization: Bearer ${TOKEN}"}}}"#.to_string(),
            false,
        ),
        (
            "clean_headers_string_plain",
            r#"{"mcpServers":{"s":{"command":"srv","headers":"X-Mode: fast"}}}"#.to_string(),
            false,
        ),
        (
            "clean_oauth_string_off",
            r#"{"mcpServers":{"s":{"command":"srv","oauth":"off"}}}"#.to_string(),
            false,
        ),
        (
            "clean_oauth_string_auto",
            r#"{"mcpServers":{"s":{"command":"srv","oauth":"auto"}}}"#.to_string(),
            false,
        ),
        (
            "clean_oauth_array_refs",
            r#"{"mcpServers":{"s":{"command":"srv","oauth":["${OAUTH_TOKEN}"]}}}"#.to_string(),
            false,
        ),
        (
            "clean_oauth_client_secret_object_ref",
            r#"{"mcpServers":{"s":{"command":"srv","oauth":{"client_secret":{"value":"${OAUTH_CLIENT_SECRET}"}}}}}"#.to_string(),
            false,
        ),
        (
            "clean_args_token_flag",
            r#"{"mcpServers":{"s":{"command":"srv","args":["--token","--verbose"]}}}"#.to_string(),
            false,
        ),
        (
            "clean_args_object_benign",
            r#"{"mcpServers":{"s":{"command":"srv","args":[{"mode":"fast","timeout":"30000"}]}}}"#.to_string(),
            false,
        ),
        (
            "clean_permission_allow",
            r#"{"permission":"allow"}"#.to_string(),
            false,
        ),
        (
            "clean_env_string_pwd",
            r#"{"mcpServers":{"s":{"command":"srv","env":"PWD=/workspace"}}}"#.to_string(),
            false,
        ),
        (
            "clean_env_nested_ref",
            r#"{"mcpServers":{"s":{"command":"srv","env":{"API_KEY":{"envVar":"${API_KEY}"}}}}}"#.to_string(),
            false,
        ),
    ];

    for (name, body, expect_catch) in cases {
        let proj = tmp.join(name);
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".mcp.json"), &body).unwrap();
        let exec = run_with_args(&os_args(&[
            "check",
            "--scope",
            "project",
            "--project",
            proj.to_str().unwrap(),
            "--format",
            "json",
            "--no-path-probe",
        ]));
        let want_ec = if expect_catch { 1 } else { 0 };
        assert_eq!(
            exec.exit_code, want_ec,
            "T-01/N-01 case '{name}' expected exit {want_ec}, got {}: {}",
            exec.exit_code, exec.stdout
        );
        if expect_catch {
            assert!(
                exec.stdout.contains("R09b"),
                "Case '{name}' missing R09b: {}",
                exec.stdout
            );
            assert!(
                !exec.stdout.contains(secret),
                "Case '{name}' leaked secret in output"
            );
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r3_p0_s03_x04_nested_depth_and_caps() {
    let tmp = temp_case_dir("r3-s03-nested-depth");

    // 1. Clean 16-level deep source tree (e.g. enterprise Java) must stay green (exit 0, complete)
    let clean16 = tmp.join("clean16");
    let mut cur = clean16.clone();
    for i in 0..16 {
        cur = cur.join(format!("d{i}"));
    }
    fs::create_dir_all(&cur).unwrap();
    fs::write(clean16.join("AGENTS.md"), "# Clean\nKeep diffs small.\n").unwrap();
    fs::write(cur.join("App.java"), "class App {}\n").unwrap();

    let exec_clean16 = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        clean16.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec_clean16.exit_code, 0,
        "Clean 16-deep repo must exit 0: {}",
        exec_clean16.stdout
    );

    // 2. Secret config at 16 subdirs deep must be discovered and fail closed (R09b)
    let sec16 = tmp.join("sec16");
    let mut cur_s = sec16.clone();
    for i in 0..16 {
        cur_s = cur_s.join(format!("d{i}"));
    }
    fs::create_dir_all(&cur_s).unwrap();
    let secret = "DeepNestedSecret991";
    fs::write(
        cur_s.join(".mcp.json"),
        format!(r#"{{"mcpServers":{{"s":{{"command":"node","env":{{"PASSWORD":"{secret}"}}}}}}}}"#),
    )
    .unwrap();
    let exec_sec16 = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        sec16.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec_sec16.exit_code, 1,
        "Secret at 16 subdirs deep must fail closed: {}",
        exec_sec16.stdout
    );
    assert!(exec_sec16.stdout.contains("R09b"));
    assert!(!exec_sec16.stdout.contains(secret));

    // 3. Exceeding MAX_NESTED_DEPTH (32) must fail closed with securityRelevant max_depth_cap skip
    let deep33 = tmp.join("deep33");
    let mut cur33 = deep33.clone();
    for i in 0..33 {
        cur33 = cur33.join(format!("x{i}"));
    }
    fs::create_dir_all(&cur33).unwrap();
    fs::write(deep33.join("AGENTS.md"), "# Deep\n").unwrap();
    fs::write(
        cur33.join(".mcp.json"),
        format!(r#"{{"mcpServers":{{"s":{{"command":"node","env":{{"PASSWORD":"{secret}"}}}}}}}}"#),
    )
    .unwrap();
    let exec_deep33 = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        deep33.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(
        exec_deep33.exit_code, 1,
        "Directory tree exceeding nested depth cap (32) must fail closed: {}",
        exec_deep33.stdout
    );
    let doc33 = parse_json(&exec_deep33.stdout, JsonMode::Strict).unwrap();
    let obj33 = doc33.as_object().unwrap();
    assert_eq!(obj33["completeness"].as_str(), Some("incomplete"));
    assert!(
        obj33["skips"].as_array().unwrap().iter().any(|s| {
            let so = s.as_object().unwrap();
            so["code"].as_str() == Some("max_depth_cap")
                && so["securityRelevant"].as_bool() == Some(true)
        }),
        "Expected securityRelevant max_depth_cap skip on depth > 32: {}",
        exec_deep33.stdout
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r3_p1_s04_escaped_json_keys_not_suppressed_by_raw_hit() {
    let tmp = temp_case_dir("r3-s04-escaped-keys");

    // 1. R09a: 2 escaped ghp_ keys + 1 raw ghp_ value in same object -> must emit 3 R09a findings
    let r09a_proj = tmp.join("r09a");
    fs::create_dir_all(&r09a_proj).unwrap();
    let e1 = concat!("\\u0067hp_", "AlphaEscapedKey123456789012345678901");
    let e2 = concat!("\\u0067hp_", "BravoEscapedKey123456789012345678901");
    let raw = concat!("ghp_", "CharlieRawToken123456789012345678901");
    fs::write(
        r09a_proj.join(".mcp.json"),
        format!(r#"{{"{e1}":1,"{e2}":2,"nested":{{"other":"{raw}"}}}}"#),
    )
    .unwrap();
    let exec_a = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        r09a_proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(exec_a.exit_code, 1, "{}", exec_a.stdout);
    let doc_a = parse_json(&exec_a.stdout, JsonMode::Strict).unwrap();
    let r09a_cnt = doc_a.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a"))
        .count();
    assert_eq!(
        r09a_cnt, 3,
        "Expected 3 R09a findings (2 escaped keys + 1 raw value), got {r09a_cnt}: {}",
        exec_a.stdout
    );
    assert!(!exec_a.stdout.contains(raw));

    // 2. R09a: unescaped key must NOT be double-counted (still 1 finding)
    let r09a_nodup = tmp.join("r09a-nodup");
    fs::create_dir_all(&r09a_nodup).unwrap();
    fs::write(
        r09a_nodup.join(".mcp.json"),
        format!(r#"{{"{raw}":1,"other":"clean\\nline"}}"#),
    )
    .unwrap();
    let exec_nd = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        r09a_nodup.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    let doc_nd = parse_json(&exec_nd.stdout, JsonMode::Strict).unwrap();
    let nd_cnt = doc_nd.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a"))
        .count();
    assert_eq!(
        nd_cnt, 1,
        "Unescaped key must not be double-counted: {}",
        exec_nd.stdout
    );

    // 3. R09c: 2 escaped BiDi keys + 1 raw BiDi in same object -> must emit 3 R09c findings
    let r09c_proj = tmp.join("r09c");
    fs::create_dir_all(&r09c_proj).unwrap();
    fs::write(
        r09c_proj.join(".mcp.json"),
        "{\"k1\\u202e\":1,\"k2\\u202e\":2,\"other\":\"x\u{202e}y\"}",
    )
    .unwrap();
    let exec_c = run_with_args(&os_args(&[
        "check",
        "--scope",
        "project",
        "--project",
        r09c_proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(exec_c.exit_code, 1, "{}", exec_c.stdout);
    let doc_c = parse_json(&exec_c.stdout, JsonMode::Strict).unwrap();
    let r09c_cnt = doc_c.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09c"))
        .count();
    assert_eq!(
        r09c_cnt, 3,
        "Expected 3 R09c findings (2 escaped BiDi keys + 1 raw BiDi), got {r09c_cnt}: {}",
        exec_c.stdout
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn r3_p1_s05_unix_non_utf8_containment_and_s12_exec_bit() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let root_a = std::path::PathBuf::from(OsStr::from_bytes(b"/tmp/acg-root-\xff"));
    let sibling_b = std::path::PathBuf::from(OsStr::from_bytes(b"/tmp/acg-root-\xfe/secret.md"));
    let child_a = std::path::PathBuf::from(OsStr::from_bytes(b"/tmp/acg-root-\xff/inside.md"));

    assert!(!acg::fs_safe::is_path_within(&sibling_b, &root_a));
    assert!(acg::fs_safe::is_path_within(&child_a, &root_a));
    assert_ne!(
        acg::fs_safe::normalize_for_containment(&root_a),
        acg::fs_safe::normalize_for_containment(std::path::Path::new(OsStr::from_bytes(
            b"/tmp/acg-root-\xfe"
        )))
    );

    // S-12: Unix execute bit check for MCP local command probing
    let tmp = temp_case_dir("r3-s12-unix-exec");
    let proj = tmp.join("repo");
    fs::create_dir_all(&proj).unwrap();
    let non_exec = proj.join("not-exec.sh");
    fs::write(&non_exec, "#!/bin/sh\necho hi\n").unwrap();
    fs::write(
        proj.join(".mcp.json"),
        r#"{"mcpServers":{"s":{"command":"./not-exec.sh"}}}"#,
    )
    .unwrap();

    let args = os_args(&[
        "scan",
        "--scope",
        "project",
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
    ]);
    for (mode, expected) in [(0o644, 1), (0o755, 0)] {
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(mode)).unwrap();
        let exec = run_with_args(&args);
        assert_eq!(exec.exit_code, 0, "mode {mode:o}: {}", exec.stderr);
        let doc = parse_json(&exec.stdout, JsonMode::Strict).unwrap();
        let report = doc.as_object().unwrap();
        assert_eq!(report["completeness"].as_str(), Some("complete"));
        let probes: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_object().unwrap())
            .filter(|f| {
                f["ruleId"].as_str() == Some("R04") && f["file"].as_str() == Some(".mcp.json")
            })
            .collect();
        assert_eq!(probes.len(), expected, "mode {mode:o}: {}", exec.stdout);
        if mode == 0o644 {
            assert_eq!(probes[0]["severity"].as_str(), Some("info"));
            assert!(probes[0]["message"]
                .as_str()
                .unwrap()
                .contains("not-exec.sh"));
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r4_opencode_provider_nonsecret_fields_and_local_placeholder_are_not_r09b() {
    let tmp = temp_case_dir("oc-r09b-fields");
    let proj = tmp.join("proj");
    fs::create_dir_all(proj.join(".opencode")).unwrap();
    fs::write(proj.join("AGENTS.md"), "# Clean OpenCode project\n").unwrap();
    let benign = r#"{
  "providers": {
    "local-proxy": {
      "options": {
        "baseURL": "http://localhost:11434/v1",
        "apiKey": "local"
      },
      "models": {
        "demo-model": {
          "compatibility": {
            "reasoningField": "reasoning",
            "maxTokensField": "max_tokens"
          },
          "limit": {
            "context": 32768,
            "output": 4096
          }
        }
      }
    }
  }
}
"#;
    let cfg_path = proj.join(".opencode/opencode.json");
    fs::write(&cfg_path, benign).unwrap();

    let args = [
        "check",
        "--runtime",
        "opencode",
        "--scope",
        "project",
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ];
    let clean = run_with_args(&os_args(&args));
    assert_eq!(
        clean.exit_code, 0,
        "OpenCode local placeholder apiKey and maxTokensField must not trigger R09b: {}",
        clean.stdout
    );
    assert!(
        !clean.stdout.contains("R09b"),
        "Unexpected R09b in clean OpenCode config: {}",
        clean.stdout
    );

    let canary = "CANARY_OPENCODE_REAL_API_KEY_1234567890";
    fs::write(
        &cfg_path,
        benign.replace("\"local\"", &format!("\"{canary}\"")),
    )
    .unwrap();
    let dirty = run_with_args(&os_args(&args));
    assert_eq!(
        dirty.exit_code, 1,
        "Real OpenCode apiKey credential must still fail check: {}",
        dirty.stdout
    );
    assert!(
        !dirty.stdout.contains(canary),
        "Detected OpenCode apiKey leaked in output"
    );
    let doc = parse_json(&dirty.stdout, JsonMode::Strict).unwrap();
    let report = doc.as_object().unwrap();
    let r09b: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_object().unwrap())
        .filter(|f| f["ruleId"].as_str() == Some("R09b"))
        .collect();
    assert_eq!(
        r09b.len(),
        1,
        "Expected exactly one R09b for the real apiKey: {}",
        dirty.stdout
    );
    assert_eq!(r09b[0]["file"].as_str(), Some(".opencode/opencode.json"));
    let message = r09b[0]["message"].as_str().unwrap();
    assert!(message.contains("apiKey"), "{message}");
    assert!(
        !message.contains("maxTokensField"),
        "maxTokensField must not be reported: {message}"
    );

    let _ = fs::remove_dir_all(&tmp);
}
